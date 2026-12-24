//! The messages of the kernel's packet queue (nfnetlink_queue) and packet copies (nfnetlink_log).

const QUEUE: u8 = 3;
const LOG: u8 = 4;
const REQUEST: u16 = 1;
const WANT_ANSWER: u16 = 4;
const ERROR: u16 = 2;

/// Packets are copied whole: a network card may join several to one of up to 64 KiB.
const WHOLE: u32 = 0xffff;
/// Room in which the kernel collects copies before it hands them over.
const COLLECT: u32 = 0x20000;

pub enum Message<'a> {
    /// A packet that waits for a verdict.
    Held { queue: u16, id: u32, data: &'a [u8] },
    /// A copy; the packet itself is on its way.
    Copy { group: u16, data: &'a [u8] },
    /// The answer to a request: 0 or an error number.
    Answer(i32),
}

fn attribute(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
    out.extend((value.len() as u16 + 4).to_ne_bytes());
    out.extend(kind.to_ne_bytes());
    out.extend(value);
    out.resize(aligned(out.len()), 0);
}

/// Attributes and messages begin at multiples of four.
fn aligned(len: usize) -> usize {
    (len + 3) & !3
}

/// One request: netlink header, then the header of the firewall's own messages.
fn request(subsystem: u8, kind: u8, flags: u16, number: u16, attributes: &[(u16, &[u8])]) -> Vec<u8> {
    let mut out = vec![0; 16];
    out.extend([0, 0]);
    out.extend(number.to_be_bytes());
    for (kind, value) in attributes {
        attribute(&mut out, *kind, value);
    }
    let len = out.len() as u32;
    out[..4].copy_from_slice(&len.to_ne_bytes());
    out[4..6].copy_from_slice(&(u16::from(subsystem) << 8 | u16::from(kind)).to_ne_bytes());
    out[6..8].copy_from_slice(&(REQUEST | flags).to_ne_bytes());
    out
}

/// Asks for the packets of a queue. When the queue is full or nobody answers, the kernel lets packets pass.
pub fn bind_queue(queue: u16, length: u32) -> [Vec<u8>; 2] {
    const FAIL_OPEN: u32 = 1;
    let whole = [0u8, 0, 0xff, 0xff, 2];
    [
        request(QUEUE, 2, WANT_ANSWER, queue, &[(1, &[1, 0, 0, 0])]),
        request(
            QUEUE,
            2,
            WANT_ANSWER,
            queue,
            &[
                (2, &whole),
                (3, &length.to_be_bytes()),
                (4, &FAIL_OPEN.to_be_bytes()),
                (5, &FAIL_OPEN.to_be_bytes()),
            ],
        ),
    ]
}

/// Asks for the copies of a group: together after 32 packets or a tenth of a second.
pub fn bind_log(group: u16) -> [Vec<u8>; 2] {
    let mut mode = WHOLE.to_be_bytes().to_vec();
    mode.extend([2, 0]);
    [
        request(LOG, 1, WANT_ANSWER, group, &[(1, &[1])]),
        request(
            LOG,
            1,
            WANT_ANSWER,
            group,
            &[
                (2, &mode),
                (3, &COLLECT.to_be_bytes()),
                (4, &10u32.to_be_bytes()),
                (5, &32u32.to_be_bytes()),
            ],
        ),
    ]
}

fn verdict_header(pass: bool, id: u32) -> [u8; 8] {
    let mut v = [0; 8];
    v[..4].copy_from_slice(&u32::from(pass).to_be_bytes());
    v[4..].copy_from_slice(&id.to_be_bytes());
    v
}

/// Lets every packet up to this number pass.
pub fn pass_up_to(queue: u16, id: u32) -> Vec<u8> {
    request(QUEUE, 3, 0, queue, &[(2, &verdict_header(true, id))])
}

pub fn drop_one(queue: u16, id: u32) -> Vec<u8> {
    request(QUEUE, 1, 0, queue, &[(2, &verdict_header(false, id))])
}

pub fn replace(queue: u16, id: u32, packet: &[u8]) -> Vec<u8> {
    request(
        QUEUE,
        1,
        0,
        queue,
        &[(2, &verdict_header(true, id)), (10, packet)],
    )
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// Reads all messages of one buffer.
pub fn read(mut buffer: &[u8], mut each: impl FnMut(Message)) {
    while let (Some(len), Some(kind)) = (u32_at(buffer, 0), u16_at(buffer, 4)) {
        let len = len as usize;
        let Some(message) = buffer.get(16..len) else {
            return;
        };
        if kind == ERROR {
            if let Some(code) = u32_at(message, 0) {
                each(Message::Answer(-(code as i32)));
            }
        } else if let Some(m) = packet(kind, message) {
            each(m);
        }
        buffer = buffer.get(aligned(len)..).unwrap_or(&[]);
    }
}

fn packet(kind: u16, message: &[u8]) -> Option<Message<'_>> {
    let number = u16::from_be_bytes(message.get(2..4)?.try_into().ok()?);
    let (header, payload) = match (kind >> 8) as u8 {
        QUEUE if kind & 0xff == 0 => (1, 10),
        LOG if kind & 0xff == 0 => (1, 9),
        _ => return None,
    };
    let (mut id, mut data, mut at) = (None, &[][..], 4);
    while let (Some(len), Some(kind)) = (u16_at(message, at), u16_at(message, at + 2)) {
        let value = message.get(at + 4..at + usize::from(len))?;
        match kind & 0x3fff {
            k if k == header => {
                id = value
                    .get(..4)
                    .and_then(|v| v.try_into().ok())
                    .map(u32::from_be_bytes)
            }
            k if k == payload => data = value,
            _ => {}
        }
        at += aligned(usize::from(len));
    }
    Some(if payload == 10 {
        Message::Held {
            queue: number,
            id: id?,
            data,
        }
    } else {
        Message::Copy { group: number, data }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(kind: u16, id: u32, data: &[u8]) -> Vec<u8> {
        let mut m = request(
            (kind >> 8) as u8,
            kind as u8,
            0,
            77,
            &[(1, &[id.to_be_bytes().as_slice(), &[8, 0, 2]].concat())],
        );
        attribute(&mut m, if kind >> 8 == 3 { 10 } else { 9 }, data);
        let len = m.len() as u32;
        m[..4].copy_from_slice(&len.to_ne_bytes());
        m
    }

    #[test]
    fn packets_are_read_and_damage_is_survived() {
        let mut all = sample(3 << 8, 5, b"hello");
        all.extend(sample(4 << 8, 0, b"copy"));
        let mut seen = Vec::new();
        read(&all, |m| match m {
            Message::Held { queue, id, data } => seen.push((queue, id, data.to_vec())),
            Message::Copy { group, data } => seen.push((group, 0, data.to_vec())),
            Message::Answer(_) => panic!(),
        });
        assert_eq!(seen, [(77, 5, b"hello".to_vec()), (77, 0, b"copy".to_vec())]);
        for at in 0..all.len() {
            for value in 0..=255 {
                let mut bad = all.clone();
                bad[at] = value;
                read(&bad, |_| {});
                read(&bad[..at], |_| {});
            }
        }
    }
}
