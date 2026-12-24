//! Compressed request bodies, and the addresses that are never cut off.

use karamazov_ips::engine::{Alert, Engine, Settings, Verdict};
use karamazov_ips::rules::{Loaded, Net};
use karamazov_ips::unpack::Unpacker;
use std::path::Path;

const RULE: &str = "drop http $EXTERNAL_NET any -> $HOME_NET any (msg:\"a\"; flow:to_server; http.request_body; content:\"wget http\"; sid:1;)\n\
    drop http $EXTERNAL_NET any -> $HOME_NET any (msg:\"b\"; flow:to_server; http.request_body; url_decode; content:\"tftp 192\"; sid:2;)\n";
const CLIENT: [u8; 4] = [198, 51, 100, 7];
const SERVER: [u8; 4] = [192, 168, 1, 2];

fn sum(parts: &[&[u8]]) -> [u8; 2] {
    let all: Vec<u8> = parts.concat();
    let mut t: u32 = all
        .chunks(2)
        .map(|c| u32::from(c[0]) << 8 | u32::from(*c.get(1).unwrap_or(&0)))
        .sum();
    while t >> 16 > 0 {
        t = (t & 0xffff) + (t >> 16);
    }
    (!(t as u16)).to_be_bytes()
}

/// A client that opens a connection and sends its data in pieces.
struct Talk {
    engine: Engine,
    alerts: Vec<Alert>,
    next: u32,
    now: u64,
}

impl Talk {
    fn new(spared: &str) -> Talk {
        let mut loaded = Loaded::default();
        loaded.add(RULE, 100);
        assert!(loaded.left_out.is_empty(), "{:?}", loaded.left_out);
        let settings = Settings {
            prevent: true,
            home: vec![Net::parse("192.168.0.0/16").unwrap()],
            max_flows: 64,
            max_held: 1 << 20,
            spared: Net::parse(spared).into_iter().collect(),
        };
        Talk {
            engine: Engine::new(loaded.rules, settings),
            alerts: Vec::new(),
            next: 1000,
            now: 1,
        }
    }

    fn packet(&mut self, reply: bool, seq: u32, ack: u32, flags: u8, data: &[u8]) -> Verdict {
        let (a, b, p, q) = if reply {
            (SERVER, CLIENT, 80u16, 4000u16)
        } else {
            (CLIENT, SERVER, 4000, 80)
        };
        let mut tcp = [p.to_be_bytes(), q.to_be_bytes()].concat();
        tcp.extend([seq.to_be_bytes(), ack.to_be_bytes()].concat());
        tcp.extend([0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
        let length = (40 + data.len()) as u16;
        let mut ip = vec![0x45, 0];
        ip.extend(length.to_be_bytes());
        ip.extend([0, 0, 0x40, 0, 64, 6, 0, 0]);
        ip.extend([a, b].concat());
        let check = sum(&[&ip]);
        ip[10..12].copy_from_slice(&check);
        let check = sum(&[&a, &b, &[0, 6], &(length - 20).to_be_bytes(), &tcp, data]);
        tcp[16..18].copy_from_slice(&check);
        self.now += 1;
        self.engine
            .packet(&[&ip, &tcp, data].concat(), reply, self.now, &mut self.alerts)
    }

    fn open(&mut self) {
        self.packet(false, 999, 0, 2, b"");
        self.packet(true, 4999, 1000, 18, b"");
        self.packet(false, 1000, 5000, 16, b"");
    }

    /// Returns whether everything passed.
    fn send(&mut self, data: &[u8], size: usize) -> bool {
        data.chunks(size).all(|part| {
            let seq = self.next;
            self.next += part.len() as u32;
            self.packet(false, seq, 5000, 24, part) == Verdict::Pass
        })
    }
}

fn request(coding: &str, body: &[u8]) -> Vec<u8> {
    let head = format!(
        "POST /a HTTP/1.1\r\nHost: a\r\nContent-Encoding: {coding}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    [head.as_bytes(), body].concat()
}

/// Files made with zlib (tests/packed/make.py): packed data beside its contents.
fn samples() -> Vec<(String, Vec<u8>, Vec<u8>)> {
    // More samples: PACKED=DIRECTORY
    let dir = std::env::var("PACKED").map_or_else(
        |_| Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/packed"),
        Into::into,
    );
    let mut all = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "packed") {
            let plain = std::fs::read(path.with_extension("plain")).unwrap();
            all.push((path.display().to_string(), std::fs::read(&path).unwrap(), plain));
        }
    }
    assert!(all.len() >= 8);
    all
}

fn unpack(data: &[u8], size: usize) -> Vec<u8> {
    let (mut u, mut out) = (Unpacker::default(), Vec::new());
    for part in data.chunks(size) {
        let mut at = 0;
        while at < part.len() {
            at += u.read(&part[at..], &mut out);
        }
    }
    out
}

#[test]
fn what_zlib_packs_is_unpacked_however_it_arrives() {
    for (name, packed, plain) in samples() {
        for size in [1, 2, 7, 100, 1400, usize::MAX] {
            assert!(unpack(&packed, size) == plain, "{name} in pieces of {size}");
        }
    }
}

/// A small generator, so that a failure can be repeated.
struct Random(u64);

impl Random {
    fn next(&mut self, below: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % below as u64) as usize
    }
}

/// More cases: CASES=1000000 SEED=7 cargo test --release --test packed
#[test]
fn damaged_data_does_no_harm() {
    let setting = |name: &str, or: u64| {
        std::env::var(name)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(or)
    };
    let (cases, mut random) = (setting("CASES", 3000), Random(setting("SEED", 1) * 7919 + 1));
    let samples = samples();
    for _ in 0..cases {
        let mut data = samples[random.next(samples.len())].1.clone();
        data.truncate(1 + random.next(data.len().min(6000)));
        for _ in 0..=random.next(8) {
            let near = if random.next(2) == 0 { 40 } else { 6000 };
            let at = random.next(data.len().min(near));
            data[at] = random.next(256) as u8;
        }
        let (size, mut u, mut out) = (1 + random.next(2000), Unpacker::default(), Vec::new());
        for part in data.chunks(size) {
            let mut at = 0;
            while at < part.len() {
                let (before, was) = (out.len(), at);
                at += u.read(&part[at..], &mut out);
                assert!(at > was || out.len() > before, "no progress");
                assert!(out.len() - before <= 5000, "too much in one step");
                assert!(u.bytes() < 72 * 1024, "too much memory");
            }
        }
    }
}

#[test]
fn an_attack_in_a_compressed_body_is_cut_off() {
    let mut seen = 0;
    for (name, packed, plain) in samples() {
        let bad = [&b"wget http"[..], b"tftp+192"]
            .iter()
            .any(|w| plain.windows(w.len()).any(|p| p == *w));
        seen += usize::from(bad);
        for size in [1, 100, 1400] {
            for coding in ["gzip", "x-gzip", "Deflate"] {
                let mut talk = Talk::new("");
                talk.open();
                let passed = talk.send(&request(coding, &packed), size);
                assert_eq!(passed, !bad, "{name} as {coding} in pieces of {size}");
            }
        }
        // The next request on the connection is read as itself.
        if !bad {
            let mut talk = Talk::new("");
            talk.open();
            assert!(talk.send(&request("gzip", &packed), 1400));
            assert!(!talk.send(&request("identity", b"x=wget http://a.b/"), 1400));
        }
    }
    assert!(seen >= 5);
}

#[test]
fn a_false_header_hides_nothing() {
    let mut talk = Talk::new("");
    talk.open();
    assert!(!talk.send(&request("gzip", b"x=wget http://a.b/"), 1400));
    // A gzip file whose name is the attack, for a device that does not know the header.
    let mut body = vec![0x1f, 0x8b, 8, 8, 0, 0, 0, 0, 0, 3];
    body.extend(b"x=wget http://a.b/\0\x03\0\0\0\0\0\0\0\0\0");
    let mut talk = Talk::new("");
    talk.open();
    assert!(!talk.send(&request("gzip", &body), 1400));
}

#[test]
fn data_made_to_grow_costs_a_limited_time() {
    // 1 MB of zeros in 1 KB, again and again.
    let zeros = std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/packed/zeros.only")).unwrap();
    let mut talk = Talk::new("");
    talk.open();
    for _ in 0..50 {
        assert!(talk.send(&request("gzip", &zeros), 1400));
    }
    assert!(talk.engine.counters.skipped >= 50);
    // Ordinary requests are still read.
    assert!(!talk.send(&request("identity", b"x=wget http://a.b/"), 1400));
}

#[test]
fn spared_addresses_are_reported_and_not_cut_off() {
    let bad = request("identity", b"x=wget http://a.b/");
    for (spared, proven, passes) in [
        ("192.168.1.2/32", true, true),
        ("192.168.1.2/32", false, true),
        ("198.51.100.0/24", true, true),
        // Without a handshake, the sender may have made its address up.
        ("198.51.100.0/24", false, false),
        ("192.168.1.3/32", true, false),
    ] {
        let mut talk = Talk::new(spared);
        if proven {
            talk.open();
        }
        assert_eq!(talk.send(&bad, 1400), passes, "{spared} {proven}");
        assert_eq!(talk.alerts.len(), 1);
        assert_eq!(talk.alerts[0].blocked, !passes);
    }
}
