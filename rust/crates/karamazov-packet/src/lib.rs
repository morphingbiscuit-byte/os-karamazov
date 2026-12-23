//! Reads the headers of a captured frame: Ethernet with up to two VLAN tags, IPv4 or IPv6 with up to
//! eight extension headers, and TCP, UDP, ICMP or ICMPv6.
//!
//! The same rules as `daemon/karamazov-dpid/packet_parse.c`, which `tests/fuzz/fuzz_parity.c` compares with
//! this crate. There is no `unsafe` code, no allocation and no dependency. A frame that ends too early, lies about
//! a length or is not the first fragment gives `None`.
#![no_std]
#![forbid(unsafe_code)]

pub mod names;

pub const MAX_VLAN_DEPTH: usize = 2;
pub const MAX_IPV6_EXT_DEPTH: usize = 8;

/// Offsets count from the start of the frame. IPv4 addresses use the first four bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Packet {
    pub vlan_id: u16,
    pub ethertype: u16,
    pub ip_version: u8,
    pub l4_proto: u8,
    pub l3_offset: u16,
    pub l3_len: u16,
    pub l4_offset: u16,
    pub payload_offset: u16,
    pub payload_len: u16,
    pub src_port: u16,
    pub dst_port: u16,
    pub tcp_flags: u8,
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
}

fn be16(bytes: &[u8], at: usize) -> Option<u16> {
    let two = bytes.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes([two[0], two[1]]))
}

fn address<const N: usize>(ip: &[u8], at: usize) -> Option<[u8; 16]> {
    let mut out = [0; 16];
    out.get_mut(..N)?.copy_from_slice(ip.get(at..at + N)?);
    Some(out)
}

/// An IP packet cut to its stated length, its upper protocol and where that begins.
struct Network<'a> {
    ip: &'a [u8],
    proto: u8,
    upper: usize,
}

fn ipv4<'a>(data: &'a [u8], out: &mut Packet) -> Option<Network<'a>> {
    let first = *data.first()?;
    let header = usize::from(first & 0x0f) * 4;
    let total = be16(data, 2)?;
    let ip = data.get(..usize::from(total))?;
    if first >> 4 != 4 || header < 20 || header > ip.len() {
        return None;
    }
    if be16(ip, 6)? & 0x1fff != 0 {
        return None; // only the first fragment carries the TCP or UDP header
    }
    out.ip_version = 4;
    out.l3_len = total;
    out.src_ip = address::<4>(ip, 12)?;
    out.dst_ip = address::<4>(ip, 16)?;
    Some(Network {
        ip,
        proto: *ip.get(9)?,
        upper: header,
    })
}

fn ipv6<'a>(data: &'a [u8], out: &mut Packet) -> Option<Network<'a>> {
    if data.first()? >> 4 != 6 {
        return None;
    }
    let total = 40u16.checked_add(be16(data, 4)?)?;
    let ip = data.get(..usize::from(total))?;
    out.ip_version = 6;
    out.l3_len = total;
    out.src_ip = address::<16>(ip, 8)?;
    out.dst_ip = address::<16>(ip, 24)?;
    let (mut proto, mut at, mut depth) = (*ip.get(6)?, 40, 0);
    // Hop-by-hop, routing, fragment, destination options, mobility, HIP and Shim6 headers.
    while matches!(proto, 0 | 43 | 44 | 60 | 135 | 139 | 140) {
        depth += 1;
        if depth > MAX_IPV6_EXT_DEPTH {
            return None;
        }
        let head = ip.get(at..at + 8)?;
        let len = if proto == 44 {
            if be16(head, 2)? & 0xfff8 != 0 {
                return None; // not the first fragment
            }
            8
        } else {
            (usize::from(head[1]) + 1) * 8
        };
        if at + len > ip.len() {
            return None;
        }
        proto = head[0];
        at += len;
    }
    Some(Network { ip, proto, upper: at })
}

/// Read one captured frame.
pub fn parse(frame: &[u8]) -> Option<Packet> {
    if frame.len() > usize::from(u16::MAX) {
        return None;
    }
    let mut out = Packet {
        ethertype: be16(frame, 12)?,
        ..Packet::default()
    };
    let mut l3 = 14;
    let mut tags = 0;
    while matches!(out.ethertype, 0x8100 | 0x88a8) {
        if tags == MAX_VLAN_DEPTH {
            return None;
        }
        out.vlan_id = be16(frame, l3)? & 0x0fff;
        out.ethertype = be16(frame, l3 + 2)?;
        l3 += 4;
        tags += 1;
    }
    let data = frame.get(l3..)?;
    let net = match out.ethertype {
        0x0800 => ipv4(data, &mut out)?,
        0x86dd => ipv6(data, &mut out)?,
        _ => return None,
    };
    let l4 = net.ip.get(net.upper..)?;
    let (header, end) = match net.proto {
        6 => {
            let header = usize::from(*l4.get(12)? >> 4) * 4;
            if header < 20 {
                return None;
            }
            out.tcp_flags = *l4.get(13)?;
            (header, l4.len())
        }
        17 => (8, usize::from(be16(l4, 4)?)),
        1 | 58 => (4, l4.len()),
        _ => (0, l4.len()),
    };
    let payload = l4.get(header..end)?;
    if matches!(net.proto, 6 | 17) {
        out.src_port = be16(l4, 0)?;
        out.dst_port = be16(l4, 2)?;
    }
    out.l4_proto = net.proto;
    out.l3_offset = u16::try_from(l3).ok()?;
    out.l4_offset = u16::try_from(l3 + net.upper).ok()?;
    out.payload_offset = u16::try_from(l3 + net.upper + header).ok()?;
    out.payload_len = u16::try_from(payload.len()).ok()?;
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP4: [u8; 58] = [
        2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0, //
        0x45, 0, 0, 44, 0, 0, 0, 0, 64, 6, 0, 0, 192, 0, 2, 1, 198, 51, 100, 2, //
        0x9c, 0x40, 1, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x18, 0, 0, 0, 0, 0, 0, b'a', b'b', b'c', b'd',
    ];

    #[test]
    fn reads_tcp_over_ipv4() {
        let p = parse(&TCP4).unwrap();
        assert_eq!((p.src_port, p.dst_port, p.tcp_flags), (40000, 443, 0x18));
        assert_eq!(
            (p.l3_offset, p.l4_offset, p.payload_offset, p.payload_len),
            (14, 34, 54, 4)
        );
        assert_eq!(&p.dst_ip[..5], &[198, 51, 100, 2, 0]);
    }

    #[test]
    fn a_cut_frame_is_refused_at_every_length() {
        for n in 0..TCP4.len() {
            assert_eq!(parse(&TCP4[..n]), None, "{n}");
        }
    }

    #[test]
    fn later_fragments_and_wrong_lengths_are_refused() {
        for (at, value) in [
            (21, 1),
            (14, 0x44),
            (14, 0x4f),
            (14, 0x65),
            (17, 43),
            (17, 19),
            (46, 0x40),
            (46, 0xf0),
        ] {
            let mut f = TCP4;
            f[at] = value;
            let want = if (at, value) == (17, 43) { Some(3) } else { None };
            assert_eq!(parse(&f).map(|p| p.payload_len), want, "{at} {value}");
        }
    }

    #[test]
    fn no_single_changed_byte_panics() {
        for at in 0..TCP4.len() {
            for value in 0..=255 {
                let mut f = TCP4;
                f[at] = value;
                let _ = parse(&f);
            }
        }
    }
}
