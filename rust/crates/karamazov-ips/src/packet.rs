//! Reads an IP packet as the kernel's netfilter hands it over: already put together from fragments, without a link header.

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Endpoint {
    /// IPv4 addresses are stored as `::ffff:a.b.c.d`.
    pub ip: [u8; 16],
    pub port: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug)]
pub struct Packet<'a> {
    pub proto: Proto,
    pub src: Endpoint,
    pub dst: Endpoint,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    /// The sender's clock, from the timestamps option.
    pub stamp: Option<u32>,
    /// The clock value of the other side that this packet answers.
    pub echo: Option<u32>,
    /// Carries a signature option (MD5 or AO). A receiver without a key for it throws the packet away.
    pub signed: bool,
    /// The place of a byte that most receivers leave out of the data, because it is marked as urgent. Counted from the
    /// start of the payload; it can be in a later packet.
    pub urgent: Option<u32>,
    /// Length of the IP header with its extensions, where the TCP or UDP header begins.
    pub l4: usize,
    pub payload: &'a [u8],
}

pub const FIN: u8 = 1;
pub const SYN: u8 = 2;
pub const RST: u8 = 4;
pub const ACK: u8 = 16;
pub const URG: u8 = 32;

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

pub fn v4(b: [u8; 4]) -> [u8; 16] {
    let mut ip = [0; 16];
    ip[10] = 0xff;
    ip[11] = 0xff;
    ip[12..].copy_from_slice(&b);
    ip
}

pub fn is_v4(ip: &[u8; 16]) -> bool {
    ip[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]
}

/// Both clock values and whether there is a signature.
fn options(mut o: &[u8]) -> (Option<u32>, Option<u32>, bool) {
    let (mut stamp, mut echo, mut signed) = (None, None, false);
    while let [kind, rest @ ..] = o {
        let len = match (kind, rest.first()) {
            (0, _) => break,
            (1, _) => 1,
            (_, Some(&n)) if n >= 2 => usize::from(n),
            _ => break,
        };
        let Some(option) = o.get(..len) else { break };
        match (kind, len) {
            (8, 10) => (stamp, echo) = (be32(option, 2), be32(option, 6)),
            (19 | 29, _) => signed = true,
            _ => {}
        }
        o = &o[len..];
    }
    (stamp, echo, signed)
}

/// `None` for anything but a complete TCP or UDP packet.
pub fn parse(data: &[u8]) -> Option<Packet<'_>> {
    let first = *data.first()?;
    let (ip, proto, l4, src, dst) = match first >> 4 {
        4 => {
            let header = usize::from(first & 15) * 4;
            let ip = data.get(..usize::from(be16(data, 2)?))?;
            if header < 20 || be16(ip, 6)? & 0x1fff != 0 {
                return None;
            }
            let src = v4(ip.get(12..16)?.try_into().ok()?);
            let dst = v4(ip.get(16..20)?.try_into().ok()?);
            (ip, *ip.get(9)?, header, src, dst)
        }
        6 => {
            let ip = data.get(..40 + usize::from(be16(data, 4)?))?;
            let (mut next, mut at) = (*ip.get(6)?, 40);
            loop {
                // As many as there are, as in the kernel: each takes at least 8 bytes of the packet.
                // Hop-by-hop options, routing, destination options; a fragment header only on a whole packet.
                let len = match next {
                    0 | 43 | 60 => (usize::from(*ip.get(at + 1)?) + 1) * 8,
                    44 if be16(ip, at + 2)? & 0xfff8 == 0 => 8,
                    _ => break,
                };
                next = *ip.get(at)?;
                at += len;
            }
            (
                ip,
                next,
                at,
                ip.get(8..24)?.try_into().ok()?,
                ip.get(24..40)?.try_into().ok()?,
            )
        }
        _ => return None,
    };
    let seg = ip.get(l4..)?;
    let (sport, dport) = (be16(seg, 0)?, be16(seg, 2)?);
    let ends = |port_src, port_dst| {
        (
            Endpoint {
                ip: src,
                port: port_src,
            },
            Endpoint {
                ip: dst,
                port: port_dst,
            },
        )
    };
    let (src, dst) = ends(sport, dport);
    match proto {
        6 => {
            let header = usize::from(*seg.get(12)? >> 4) * 4;
            if header < 20 {
                return None;
            }
            let (stamp, echo, signed) = options(seg.get(20..header)?);
            let (flags, payload) = (*seg.get(13)?, seg.get(header..)?);
            let urgent = u32::from(be16(seg, 18)?).saturating_sub(1);
            Some(Packet {
                proto: Proto::Tcp,
                urgent: (flags & URG != 0).then_some(urgent),
                stamp,
                echo,
                signed,
                src,
                dst,
                seq: be32(seg, 4)?,
                ack: be32(seg, 8)?,
                flags,
                l4,
                payload,
            })
        }
        17 => Some(Packet {
            proto: Proto::Udp,
            stamp: None,
            echo: None,
            signed: false,
            urgent: None,
            src,
            dst,
            seq: 0,
            ack: 0,
            flags: 0,
            l4,
            payload: seg.get(8..usize::from(be16(seg, 4)?))?,
        }),
        _ => None,
    }
}

fn sum(bytes: &[u8], start: u32) -> u32 {
    let mut total = start;
    for two in bytes.chunks(2) {
        total += u32::from(two[0]) << 8 | u32::from(two.get(1).copied().unwrap_or(0));
    }
    total
}

fn fold(mut total: u32) -> u16 {
    while total > 0xffff {
        total = (total & 0xffff) + (total >> 16);
    }
    !(total as u16)
}

/// Whether the checksum of a TCP or UDP packet is right. A receiver throws the packet away if it is not. `unfinished`:
/// also accept a packet whose checksum the network card is still to complete, as in copies of joined packets.
pub fn intact(data: &[u8], unfinished: bool) -> bool {
    let Some(p) = parse(data) else { return true };
    let v6 = data[0] >> 4 == 6;
    let (end, addresses, number) = if v6 {
        let len = 40 + usize::from(u16::from_be_bytes([data[4], data[5]]));
        (len, &data[8..40], if p.proto == Proto::Tcp { 6 } else { 17 })
    } else {
        let len = usize::from(u16::from_be_bytes([data[2], data[3]]));
        (len, &data[12..20], u32::from(data[9]))
    };
    // What follows a datagram within its IP packet is cut off by the receiver.
    let end = if p.proto == Proto::Udp {
        p.l4 + 8 + p.payload.len()
    } else {
        end
    };
    let segment = &data[p.l4..end];
    let len = segment.len() as u32;
    let start = sum(addresses, 0) + number + (len >> 16) + (len & 0xffff);
    let place = if p.proto == Proto::Tcp { 16 } else { 6 };
    let field = u16::from_be_bytes([segment[place], segment[place + 1]]);
    (p.proto == Proto::Udp && field == 0 && !v6)
        || fold(sum(segment, start)) == 0
        || (unfinished && field == !fold(start))
}

/// The same packet as a TCP reset without data: whoever receives it closes the connection at once.
pub fn into_reset(data: &[u8], seq: u32) -> Option<Vec<u8>> {
    let p = parse(data)?;
    if p.proto != Proto::Tcp {
        return None;
    }
    let mut out = data.get(..p.l4 + 20)?.to_vec();
    let len = out.len();
    if out[0] >> 4 == 4 {
        out[2..4].copy_from_slice(&u16::try_from(len).ok()?.to_be_bytes());
        out[10..12].fill(0);
        let check = fold(sum(&out[..p.l4], 0));
        out[10..12].copy_from_slice(&check.to_be_bytes());
    } else {
        out[4..6].copy_from_slice(&u16::try_from(len - 40).ok()?.to_be_bytes());
    }
    let addresses = if out[0] >> 4 == 4 {
        sum(&out[12..20], 0)
    } else {
        sum(&out[8..40], 0)
    };
    let seg = &mut out[p.l4..];
    seg[4..8].copy_from_slice(&seq.to_be_bytes());
    seg[12] = 5 << 4;
    seg[13] = RST | (p.flags & ACK);
    seg[14..20].fill(0);
    let check = fold(sum(seg, addresses + 6 + 20));
    seg[16..18].copy_from_slice(&check.to_be_bytes());
    Some(out)
}
