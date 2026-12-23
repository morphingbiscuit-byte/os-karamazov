//! Reads a recording in the pcap format, to test rules without a router.

use karamazov_ips::engine::Engine;
use karamazov_ips::packet::{parse, Proto, ACK, SYN};
use std::collections::HashMap;
use std::io::Read;

/// Where the IP packet begins, by link type.
fn link(kind: u32, frame: &[u8]) -> Option<&[u8]> {
    match kind {
        1 => {
            let mut at = 12;
            loop {
                match frame.get(at..at + 2)? {
                    [0x81, 0] | [0x88, 0xa8] => at += 4,
                    [8, 0] | [0x86, 0xdd] => return frame.get(at + 2..),
                    _ => return None,
                }
            }
        }
        101 | 12 | 14 | 228 | 229 => Some(frame),
        113 => frame.get(16..),
        276 => frame.get(20..),
        _ => None,
    }
}

pub fn replay(path: &str, engine: &mut Engine) -> Result<(), String> {
    let text = |e: std::io::Error| format!("{path}: {e}");
    let mut file = std::io::BufReader::new(std::fs::File::open(path).map_err(text)?);
    let mut head = [0; 24];
    file.read_exact(&mut head).map_err(text)?;
    let little = match head[..4] {
        [0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1] => true,
        [0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d] => false,
        _ => return Err(format!("{path} is no pcap file")),
    };
    let number = |b: &[u8]| {
        let b = [b[0], b[1], b[2], b[3]];
        if little {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        }
    };
    let kind = number(&head[20..]) & 0xffff;
    // Who called: the kernel knows this on a router. Here the first packet tells, or the answer to a first packet.
    let mut callers: HashMap<_, bool> = HashMap::new();
    let (mut alerts, mut frame, mut spent) = (Vec::new(), Vec::new(), std::time::Duration::ZERO);
    let mut record = [0; 16];
    while file.read_exact(&mut record).is_ok() {
        let len = number(&record[8..]) as usize;
        if len > 1 << 20 {
            return Err(format!("{path} is damaged"));
        }
        frame.resize(len, 0);
        if file.read_exact(&mut frame).is_err() {
            break;
        }
        let time = f64::from(number(&record)) + f64::from(number(&record[4..])) / 1e6;
        let Some(data) = link(kind, &frame) else { continue };
        let Some(p) = parse(data) else { continue };
        let ordered = p.src <= p.dst;
        let pair = if ordered {
            (p.proto == Proto::Tcp, p.src, p.dst)
        } else {
            (p.proto == Proto::Tcp, p.dst, p.src)
        };
        let first = !callers.contains_key(&pair);
        let answer = p.flags & (SYN | ACK) == SYN | ACK;
        if first || p.flags & SYN != 0 {
            callers.insert(pair, ordered != answer);
        }
        let reply = callers[&pair] != ordered;
        let start = std::time::Instant::now();
        engine.packet(data, reply, (time * 1000.0) as u64, &mut alerts);
        spent += start.elapsed();
        if engine.counters.packets % 4096 == 0 {
            engine.tidy((time * 1000.0) as u64);
        }
        print!("{}", super::lines(engine, &mut alerts, time));
    }
    let c = engine.counters;
    eprintln!(
        "{} packets, {} bytes, {} rules tested, {} alerts, {} conflicts, {} gaps, {} skipped, {:.0} ns for each packet",
        c.packets,
        c.bytes,
        c.tested,
        c.alerts,
        c.conflicts,
        c.gaps,
        c.skipped,
        spent.as_nanos() as f64 / c.packets.max(1) as f64
    );
    Ok(())
}
