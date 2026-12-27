//! Reads the headers of a captured frame: Ethernet or what other interfaces have in its place, up to two VLAN tags,
//! PPPoE, IPv4 or IPv6 with extension headers, and TCP, UDP, ICMP or ICMPv6.
//!
//! The same rules as `daemon/karamazov-dpid/packet_parse.c`, which `tests/fuzz/fuzz_parity.c` compares with
//! this crate. There is no `unsafe` code, no allocation and no dependency. A frame that ends too early, lies about
//! a length or is not the first fragment gives `None`.
#![no_std]
#![forbid(unsafe_code)]

mod initial;
pub mod names;
pub mod quic;

pub const MAX_VLAN_DEPTH: usize = 2;
/// With more, a packet is `FORM_ODD`.
pub const MAX_IPV6_EXT_DEPTH: usize = 8;

/// The first of several IP fragments: the rest of the payload is not seen.
pub const FORM_CUT: u8 = 1;
/// The same, but it ends inside the TCP header. Only its first 8 bytes can be read.
pub const FORM_HEADER_CUT: u8 = 2;
/// No system sends it, but servers may take it: UDP over IPv6 with a length of zero, too many extension headers.
pub const FORM_ODD: u8 = 4;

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
    /// `FORM_`
    pub form: u8,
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
    /// The first of several fragments.
    cut: bool,
}

fn ipv4<'a>(data: &'a [u8], out: &mut Packet) -> Option<Network<'a>> {
    let first = *data.first()?;
    let header = usize::from(first & 0x0f) * 4;
    let total = be16(data, 2)?;
    let ip = data.get(..usize::from(total))?;
    if first >> 4 != 4 || header < 20 || header > ip.len() {
        return None;
    }
    let place = be16(ip, 6)?;
    if place & 0x1fff != 0 {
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
        cut: place & 0x2000 != 0,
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
    let (mut proto, mut at, mut depth, mut cut) = (*ip.get(6)?, 40, 0, false);
    // Hop-by-hop, routing, fragment, destination options, mobility, HIP and Shim6 headers.
    while matches!(proto, 0 | 43 | 44 | 60 | 135 | 139 | 140) {
        depth += 1;
        if depth > MAX_IPV6_EXT_DEPTH {
            out.form = FORM_ODD; // each header has 8 bytes or more, so the packet ends the loop
        }
        let head = ip.get(at..at + 8)?;
        let len = if proto == 44 {
            let place = be16(head, 2)?;
            if place & 0xfff8 != 0 {
                return None; // not the first fragment
            }
            cut = place & 1 != 0;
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
    Some(Network {
        ip,
        proto,
        upper: at,
        cut,
    })
}

const IPV4: u16 = 0x0800;
const IPV6: u16 = 0x86dd;

/// The EtherType for a PPP protocol, 0 for one that is not read.
fn of_ppp(proto: u16) -> u16 {
    match proto {
        0x0021 => IPV4,
        0x0057 => IPV6,
        _ => 0,
    }
}

/// Where the packet begins and its EtherType. `link`: `KARAMAZOV_LINK_` in `packet_parse.h`.
fn link_header(link: i32, frame: &[u8]) -> Option<(usize, u16)> {
    let at = match link {
        0 | 108 => 4, // four bytes whose order and numbers differ between systems
        1 => 14,
        9 if frame.starts_with(&[0xff, 0x03]) => 4,
        9 => 2,
        12 | 14 | 101 => 0,
        51 => 8,
        113 => 16,
        276 => 20,
        _ => return None,
    };
    let first = *frame.get(at)?;
    let ethertype = match link {
        1 | 113 => be16(frame, at - 2)?,
        276 => be16(frame, 0)?,
        9 | 51 => of_ppp(be16(frame, at - 2)?),
        _ => match first >> 4 {
            4 => IPV4,
            6 => IPV6,
            _ => 0,
        },
    };
    Some((at, ethertype))
}

/// Whether frames of this kind of interface can be read.
pub fn knows_link(link: i32) -> bool {
    link_header(link, &[0; 24]).is_some()
}

/// Read one frame that was captured on Ethernet.
pub fn parse(frame: &[u8]) -> Option<Packet> {
    parse_link(1, frame)
}

/// Read one captured frame.
pub fn parse_link(link: i32, frame: &[u8]) -> Option<Packet> {
    if frame.len() > usize::from(u16::MAX) {
        return None;
    }
    let (mut l3, ethertype) = link_header(link, frame)?;
    let mut out = Packet {
        ethertype,
        ..Packet::default()
    };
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
    if out.ethertype == 0x8864 {
        // PPPoE: version, type, code, session, length; then the PPP protocol.
        if frame.get(l3..l3 + 2)? != [0x11, 0] {
            return None;
        }
        out.ethertype = of_ppp(be16(frame, l3 + 6)?);
        l3 += 8;
    }
    let data = frame.get(l3..)?;
    let net = match out.ethertype {
        IPV4 => ipv4(data, &mut out)?,
        IPV6 => ipv6(data, &mut out)?,
        _ => return None,
    };
    let l4 = net.ip.get(net.upper..)?;
    if net.cut {
        out.form |= FORM_CUT;
    }
    let (header, end) = match net.proto {
        6 => {
            // A fragment may end after the ports and the sequence number.
            let header = match l4.get(12) {
                Some(size) => usize::from(size >> 4) * 4,
                None => 60,
            };
            if header < 20 {
                return None;
            }
            if net.cut && l4.len() >= 8 && header > l4.len() {
                out.form |= FORM_HEADER_CUT;
                (l4.len(), l4.len())
            } else {
                out.tcp_flags = *l4.get(13)?;
                (header, l4.len())
            }
        }
        // RFC 2675. Linux takes it in small packets too.
        17 if be16(l4, 4)? == 0 && out.ip_version == 6 => {
            out.form |= FORM_ODD;
            (8, l4.len())
        }
        17 if net.cut => (8, usize::from(be16(l4, 4)?).min(l4.len())),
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
    fn a_first_fragment_may_end_in_the_header() {
        let mut f = TCP4;
        f[20] = 0x20;
        assert_eq!(parse(&f).map(|p| (p.form, p.payload_len)), Some((FORM_CUT, 4)));
        for l4 in 0..20 {
            f[17] = 20 + l4;
            let want = (l4 >= 8).then_some((FORM_CUT | FORM_HEADER_CUT, 0, 443, 0));
            let got = parse(&f[..34 + usize::from(l4)]);
            assert_eq!(
                got.map(|p| (p.form, p.payload_len, p.dst_port, p.tcp_flags)),
                want,
                "{l4}"
            );
        }
    }

    #[test]
    fn odd_forms_of_ipv6_are_read_and_marked() {
        for headers in [0, 8, 9, 30] {
            for size in [0, 12] {
                let mut f = [0; 14 + 40 + 30 * 8 + 12];
                let udp = 54 + headers * 8;
                f[12..15].copy_from_slice(&[0x86, 0xdd, 0x60]);
                f[19] = (headers * 8 + 12) as u8;
                f[18] = ((headers * 8 + 12) >> 8) as u8;
                f[20] = if headers == 0 { 17 } else { 60 };
                for i in 0..headers {
                    f[54 + i * 8] = if i + 1 == headers { 17 } else { 60 };
                }
                f[udp + 5] = size;
                let want = if size == 0 || headers > 8 { FORM_ODD } else { 0 };
                let got = parse(&f[..udp + 12]).map(|p| (p.form, p.payload_len, p.l4_proto));
                assert_eq!(got, Some((want, 4, 17)), "{headers} {size}");
            }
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
