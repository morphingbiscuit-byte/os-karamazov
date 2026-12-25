use crate::engine::{as_json, Alert, Engine, Settings, Verdict};
use crate::http::{decode, dns_name, normal, tls_name, Hello};
use crate::packet::{into_reset, parse, Proto, ACK, RST, SYN};
use crate::regex::{Flags, Regex};
use crate::rules::{parse_line, Buffer, Loaded, Net};

/// Numbers that look random and are the same on every run.
struct Dice(u64);

impl Dice {
    fn roll(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as usize % n.max(1)
    }
}

const CLIENT: [u8; 4] = [203, 0, 113, 5];
const SERVER: [u8; 4] = [192, 168, 1, 10];

fn ip4(proto: u8, src: [u8; 4], dst: [u8; 4], upper: &[u8]) -> Vec<u8> {
    let mut p = vec![0x45, 0];
    p.extend(((20 + upper.len()) as u16).to_be_bytes());
    p.extend([0, 0, 0, 0, 64, proto, 0, 0]);
    p.extend(src);
    p.extend(dst);
    p.extend(upper);
    p
}

fn tcp(reply: bool, seq: u32, ack: u32, flags: u8, data: &[u8]) -> Vec<u8> {
    tcp_to(80, reply, seq, ack, flags, data)
}

fn tcp_to(port: u16, reply: bool, seq: u32, ack: u32, flags: u8, data: &[u8]) -> Vec<u8> {
    let ((a, pa), (b, pb)) = if reply {
        ((SERVER, port), (CLIENT, 40000))
    } else {
        ((CLIENT, 40000), (SERVER, port))
    };
    let mut t = Vec::new();
    t.extend(pa.to_be_bytes());
    t.extend(pb.to_be_bytes());
    t.extend(seq.to_be_bytes());
    t.extend(ack.to_be_bytes());
    t.extend([0x50, flags, 4, 0, 0, 0, 0, 0]);
    t.extend(data);
    ip4(6, a, b, &t)
}

fn udp(port: u16, data: &[u8]) -> Vec<u8> {
    let mut u = Vec::new();
    u.extend(40000u16.to_be_bytes());
    u.extend(port.to_be_bytes());
    u.extend(((8 + data.len()) as u16).to_be_bytes());
    u.extend([0, 0]);
    u.extend(data);
    ip4(17, CLIENT, SERVER, &u)
}

fn engine_with(rules: &str, prevent: bool) -> Engine {
    let mut loaded = Loaded::default();
    loaded.add(rules, 1000);
    assert!(loaded.left_out.is_empty(), "{:?}", loaded.left_out);
    let home = vec![Net::parse("192.168.0.0/16").unwrap()];
    Engine::new(
        loaded.rules,
        Settings {
            prevent,
            home,
            max_flows: 64,
            max_held: 1 << 20,
            spared: Vec::new(),
        },
    )
}

struct Talk {
    engine: Engine,
    alerts: Vec<Alert>,
    now: u64,
}

impl Talk {
    fn new(rules: &str, prevent: bool) -> Talk {
        Talk {
            engine: engine_with(rules, prevent),
            alerts: Vec::new(),
            now: 1,
        }
    }

    fn send(&mut self, packet: &[u8], reply: bool) -> Verdict {
        self.now += 1;
        self.engine.packet(packet, reply, self.now, &mut self.alerts)
    }

    fn open(&mut self) {
        self.send(&tcp(true, 5000, 1001, SYN | ACK, b""), true);
        assert_eq!(self.send(&tcp(false, 1001, 5001, ACK, b""), false), Verdict::Pass);
    }

    /// Sends client data that begins at this place of the stream.
    fn data(&mut self, at: u32, data: &[u8]) -> Verdict {
        self.send(&tcp(false, 1001u32.wrapping_add(at), 5001, ACK, data), false)
    }

    fn sids(&self) -> Vec<u32> {
        self.alerts
            .iter()
            .map(|a| self.engine.rules[a.rule as usize].sid)
            .collect()
    }
}

const RAW: &str = r#"drop tcp any any -> any any (msg:"word"; content:"attack-word"; sid:1;)"#;
const WEB: &str = r#"drop http any any -> any any (msg:"web"; flow:to_server; http.method; content:"POST"; http.uri; content:"/cgi-bin/run"; http.request_body; content:"cmd=wget"; sid:2;)"#;
const LONG: &[u8] =
    b"POST /%63gi-bin//run?x=1 HTTP/1.1\r\nHost: device\r\nContent-Length: 20\r\n\r\ncmd=wget+http://evil";

#[test]
fn a_rule_that_cannot_be_understood_is_left_out() {
    let bad = [
        "alert tcp any any -> any any (sid:1;)",
        "alert tcp any any -> any any (content:\"abc\";)",
        "alert tcp any any -> any any (content:\"abc; sid:1;)",
        "alert tcp any any -> any (content:\"abc\"; sid:1;)",
        "alert tcp any any -> any any (content:\"|0|\"; sid:1;)",
        "alert tcp any any -> any any (content:\"abc\"; flowbits:isset,x; sid:1;)",
        "alert tcp any any -> any any (content:\"abc\"; byte_test:1,>,2,3; sid:1;)",
        "alert tcp any any -> any any (content:\"abc\"; depth:2; sid:1;)",
        "alert tcp any any -> any any (content:!\"abc\"; sid:1;)",
        "alert tcp any any -> any any (content:\"abc\"; pcre:\"/a(?=b)/\"; sid:1;)",
        "alert tcp $NOWHERE any -> any any (content:\"abc\"; sid:1;)",
        "alert tcp any any -> any any (content:\"abc\"; threshold:type both,track by_src,count 5,seconds 60; sid:1;)",
        "alert smb any any -> any any (content:\"abc\"; sid:1;)",
    ];
    for line in bad {
        assert!(parse_line(line).is_err(), "{line}");
    }
    assert!(parse_line("# alert").unwrap().is_none());
}

#[test]
fn both_ways_to_name_a_buffer_mean_the_same() {
    let new = parse_line(
        r#"alert http any any -> any any (http.uri; content:"/a;b\"|41 42|"; nocase; sid:7; rev:3;)"#,
    );
    let old = parse_line(r#"alert http any any -> any any (content:"/a\;b\"AB"; nocase; http_uri; sid:7;)"#);
    for rule in [new, old] {
        let rule = rule.unwrap().unwrap();
        assert_eq!(rule.key.0, Buffer::Uri);
        assert_eq!(rule.key_content().bytes, b"/a;b\"ab");
    }
}

#[test]
fn addresses_and_ports() {
    let r = parse_line(
        r#"alert tcp !$HOME_NET ![80,443] -> [10.0.0.0/8, !10.1.0.0/16, 2001:db8::/32] [1000:2000,5] (content:"abc"; sid:1;)"#,
    )
    .unwrap()
    .unwrap();
    let ip = |t: &str| Net::parse(t).unwrap().ip;
    assert!(r.from.has(&ip("192.0.2.1"), false) && !r.from.has(&ip("192.0.2.1"), true));
    assert!(
        r.to.has(&ip("10.2.0.1"), false)
            && !r.to.has(&ip("10.1.0.1"), false)
            && !r.to.has(&ip("11.0.0.1"), false)
    );
    assert!(r.to.has(&ip("2001:db8::1"), false) && !r.to.has(&ip("2001:db9::1"), false));
    assert!(r.from_ports.has(81) && !r.from_ports.has(80));
    assert!(r.to_ports.has(1500) && r.to_ports.has(5) && !r.to_ports.has(6));
    assert!(!Net::parse("::/0").unwrap().has(&ip("192.0.2.1")));
}

#[test]
fn a_word_is_found_however_the_stream_is_cut() {
    let stream = b"some text before the attack-word and after";
    let mut dice = Dice(7);
    for round in 0..3000 {
        let mut t = Talk::new(RAW, round % 2 == 0);
        t.open();
        // Cut into parts, send some of them twice and in a mixed order.
        let mut parts = Vec::new();
        let mut at = 0;
        while at < stream.len() {
            let n = 1 + dice.roll(12).min(stream.len() - at - 1);
            parts.push((at, n));
            if dice.roll(4) == 0 {
                parts.push((at.saturating_sub(dice.roll(4)), n));
            }
            at += n;
        }
        for _ in 0..dice.roll(6) {
            let (a, b) = (dice.roll(parts.len()), dice.roll(parts.len()));
            parts.swap(a, b);
        }
        let mut whole = vec![false; stream.len()];
        for (at, n) in parts {
            if t.data(at as u32, &stream[at..at + n]) == Verdict::Pass {
                whole[at..at + n].fill(true);
            }
        }
        assert_eq!(t.sids(), [1], "round {round}");
        if round % 2 == 0 {
            // A server can only use what has nothing missing in front of it.
            assert!(
                whole[..32].contains(&false),
                "the whole word reached the server in round {round}"
            );
        }
    }
}

#[test]
fn a_second_version_of_the_same_data_is_stopped() {
    let mut t = Talk::new(RAW, true);
    t.open();
    assert_eq!(t.data(0, b"harmless--- "), Verdict::Pass);
    assert_eq!(t.data(0, b"harmless--- "), Verdict::Pass, "an honest repeat");
    assert_eq!(t.data(0, b"something else"), Verdict::Drop);
    // The same behind a gap, and for the part that fills the gap.
    assert_eq!(t.data(20, b"behind"), Verdict::Pass);
    assert_eq!(t.data(22, b"XXXX"), Verdict::Drop);
    assert_eq!(t.data(12, b"12345678BEHIND"), Verdict::Drop);
    assert_eq!(t.data(12, b"12345678behind"), Verdict::Pass);
    assert_eq!(t.engine.counters.conflicts, 3);
    assert!(t.alerts.is_empty());
}

#[test]
fn a_cut_connection_stays_cut_and_a_new_one_works() {
    let mut t = Talk::new(RAW, true);
    t.open();
    assert_eq!(t.data(0, b"first "), Verdict::Pass);
    assert_eq!(t.data(6, b"attack-word"), Verdict::Reset(1007));
    assert_eq!(t.data(6, b"attack-word"), Verdict::Reset(1007), "sent again");
    assert_eq!(t.data(17, b"more"), Verdict::Reset(1007));
    assert!(matches!(
        t.send(&tcp(true, 5001, 1007, ACK, b"x"), true),
        Verdict::Reset(_)
    ));
    assert_eq!(t.alerts.len(), 1);
    assert!(t.alerts[0].proven && t.alerts[0].blocked);
    t.open();
    assert_eq!(t.data(0, b"harmless"), Verdict::Pass);
}

#[test]
fn a_reset_is_a_correct_packet() {
    let p = tcp(false, 77, 5001, ACK | 8, b"some data");
    let r = into_reset(&p, 78).unwrap();
    let q = parse(&r).unwrap();
    assert_eq!((r.len(), q.seq, q.flags, q.payload.len()), (40, 78, RST | ACK, 0));
    let sum = |bytes: &[u8], start: u32| {
        let mut s: u32 = start
            + bytes
                .chunks(2)
                .map(|c| u32::from(c[0]) << 8 | u32::from(c[1]))
                .sum::<u32>();
        while s > 0xffff {
            s = (s & 0xffff) + (s >> 16);
        }
        s
    };
    assert_eq!(sum(&r[..20], 0), 0xffff);
    assert_eq!(sum(&r[12..], 6 + 20), 0xffff);
}

#[test]
fn a_request_is_understood_byte_by_byte() {
    for step in [1, 2, 3, 7, 40, 200] {
        let mut t = Talk::new(WEB, true);
        t.open();
        let mut last = Verdict::Pass;
        for (i, part) in LONG.chunks(step).enumerate() {
            last = t.data((i * step) as u32, part);
        }
        assert_eq!(t.sids(), [2], "step {step}");
        assert!(matches!(last, Verdict::Reset(_)));
        assert_eq!(t.alerts[0].target, b"/%63gi-bin//run?x=1");
    }
}

#[test]
fn later_requests_and_chunked_bodies_are_read() {
    let mut t = Talk::new(WEB, false);
    t.open();
    let first = b"POST /a HTTP/1.1\r\nContent-Length: 5\r\n\r\nhelloGET /b HTTP/1.1\r\n\r\n";
    let second = b"POST /cgi-bin/run HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ncmd=\r\n5;x=y\r\nwget \r\n0\r\n\r\n";
    t.data(0, first);
    assert!(t.alerts.is_empty());
    t.data(first.len() as u32, second);
    assert_eq!(t.sids(), [2]);
}

#[test]
fn words_are_found_in_tiny_chunks() {
    for size in [1, 2, 5, 9] {
        let mut t = Talk::new(WEB, false);
        t.open();
        let mut all = b"POST /cgi-bin/run HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        let body = [&vec![b'a'; 20_000][..], b"cmd=wget "].concat();
        for part in body.chunks(size) {
            all.extend(format!("{:x}\r\n", part.len()).bytes());
            all.extend(part);
            all.extend(b"\r\n");
        }
        all.extend(b"0\r\n\r\n");
        for (i, part) in all.chunks(1400).enumerate() {
            t.data((i * 1400) as u32, part);
        }
        assert_eq!(t.sids(), [2], "chunks of {size}");
    }
}

#[test]
fn tiny_messages_do_not_cost_more_than_one_look_each() {
    // Rules that wait for a second word, and packets full of messages that never have it.
    let rules: String = (11..=40)
        .map(|i| {
            format!("alert tcp any any -> any any (content:\"beginning-word\"; content:\"never{i}\"; http.uri; content:\"/no{i}\"; sid:{i};)\n")
        })
        .collect();
    let rules = format!("{rules}{WEB}");
    let mut t = Talk::new(&rules, false);
    t.open();
    let first = b"GET /beginning-word HTTP/1.1\r\n\r\n";
    t.data(0, first);
    let mut at = first.len() as u32;
    let mut most = 0;
    for unit in [
        &b"GET /\n\n"[..],
        b"POST / HTTP/1.1\nTransfer-Encoding: chunked\n\n0\n\n",
        b"0\r\n\r\n///",
    ] {
        for _ in 0..20 {
            let data = unit.repeat(1400 / unit.len());
            let before = t.engine.counters.tested;
            t.data(at, &data);
            most = most.max(t.engine.counters.tested - before);
            at += data.len() as u32;
        }
    }
    assert!(most <= 2000, "{most} tests for one packet");
    // A request in such a packet is still found.
    let last = [&b"\r\n\r\n"[..], &b"GET /\n\n".repeat(150), LONG].concat();
    t.data(at, &last);
    assert_eq!(t.sids(), [2]);
}

#[test]
fn a_full_list_of_waiting_rules_keeps_the_newest() {
    let rules: String = (11..=40)
        .map(|i| {
            format!("alert tcp any any -> any any (content:\"word-{i}\"; content:\"never\"; sid:{i};)\n")
        })
        .collect();
    let mut t = Talk::new(&format!("{rules}{WEB}"), false);
    t.open();
    let words: String = (11..=40).map(|i| format!("word-{i} ")).collect();
    let first = format!("GET /{words} HTTP/1.1\r\n\r\n");
    t.data(0, first.as_bytes());
    let (head, body) = LONG.split_at(LONG.len() - 20);
    t.data(first.len() as u32, head);
    t.data((first.len() + head.len()) as u32, body);
    assert_eq!(t.sids(), [2]);
}

#[test]
fn a_very_long_head_does_not_leave_old_places_behind() {
    // The word of a rule arrives after the head was shortened, and before it ends.
    let rules = r#"alert http any any -> any any (content:"attack-word"; http.header; content:"nothing"; sid:1;)
alert http any any -> any any (content:"other-word"; http.cookie; content:"nothing"; sid:2;)
alert http any any -> any any (http.uri; content:"/run"; http.header; content:"X-Last: yes"; sid:3;)"#;
    for step in [100, 700, 1400] {
        let mut t = Talk::new(rules, true);
        t.open();
        let mut all = b"\r\nGET /run HTTP/1.1\r\nHost: a\r\n".to_vec();
        while all.len() < 7500 {
            all.extend(b"X-Filler: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n");
        }
        all.extend(b"User-Agent: b\r\nCookie: c\r\n");
        while all.len() < 30_000 {
            all.extend(b"X-Filler: attack-word other-word aaaaaaaaaaaaaaaaaaa\r\n");
        }
        all.extend(b"X-Last: yes\r\n\r\n");
        for (i, part) in all.chunks(step).enumerate() {
            t.data((i * step) as u32, part);
        }
        assert_eq!(t.sids(), [3], "step {step}");
    }
}

#[test]
fn a_long_body_is_read_to_its_end() {
    let mut t = Talk::new(WEB, false);
    t.open();
    let mut all = b"POST /cgi-bin/run HTTP/1.1\r\nContent-Length: 100008\r\n\r\n".to_vec();
    all.extend(vec![b'a'; 100_000]);
    all.extend(b"cmd=wget");
    for (i, part) in all.chunks(1400).enumerate() {
        t.data((i * 1400) as u32, part);
    }
    assert_eq!(t.sids(), [2]);
}

#[test]
fn parts_of_a_rule_have_to_fit_together() {
    let rules = r#"
alert tcp any any -> any any (content:"one"; content:"two"; distance:2; within:5; sid:1;)
alert tcp any any -> any any (content:"start"; startswith; content:!"stop"; sid:2;)
alert tcp any any -> any any (content:"key"; pcre:"/^=[0-9]{3}$/R"; sid:3;)
alert tcp any any -> any any (content:"far"; offset:10; depth:6; sid:4;)
alert tcp any any -> any any (content:"last"; endswith; isdataat:!12; sid:5;)
"#;
    for (data, want) in [
        (&b"one..two"[..], &[1][..]),
        (b"one one.....two", &[]),
        (b"one one..two", &[1]),
        (b"one.two", &[]),
        (b"one.....two", &[]),
        (b"start", &[2]),
        (b" start", &[]),
        (b"start stop", &[]),
        (b"key=12 key=123", &[3]),
        (b"key=1234", &[]),
        (b"0123456789far", &[4]),
        (b"0123456789abcfar", &[4]),
        (b"0123456789abcdfar", &[]),
        (b"the last", &[5]),
        (b"last one", &[]),
        (b"this is the last", &[]),
    ] {
        let mut t = Talk::new(rules, false);
        t.open();
        t.data(0, data);
        assert_eq!(t.sids(), want, "{}", String::from_utf8_lossy(data));
    }
}

#[test]
fn the_direction_matters() {
    let rules = r#"alert tcp $EXTERNAL_NET any -> $HOME_NET 80 (flow:to_server; content:"abcd"; sid:1;)
alert tcp $HOME_NET 80 -> $EXTERNAL_NET any (flow:to_client; content:"wxyz"; sid:2;)"#;
    let mut t = Talk::new(rules, false);
    t.open();
    t.data(0, b"wxyz");
    t.send(&tcp(true, 5001, 1005, ACK, b"abcd"), true);
    assert!(t.alerts.is_empty());
    t.data(4, b"abcd");
    t.send(&tcp(true, 5005, 1009, ACK, b"wxyz"), true);
    assert_eq!(t.sids(), [1, 2]);
}

#[test]
fn a_made_up_sender_is_not_proven() {
    let mut t = Talk::new(RAW, false);
    // No handshake was seen, or the number of the server's answer is wrong.
    t.data(0, b"attack-word");
    assert!(!t.alerts[0].proven);
    let mut t = Talk::new(RAW, false);
    t.send(&tcp(true, 5000, 1001, SYN | ACK, b""), true);
    t.send(&tcp(false, 1001, 4999, ACK, b"attack-word"), false);
    assert!(!t.alerts[0].proven);
    let mut t = Talk::new(
        r#"drop udp any any -> any 69 (content:"attack-word"; sid:1;)"#,
        true,
    );
    assert_eq!(t.send(&udp(69, b"attack-word"), false), Verdict::Drop);
    assert!(!t.alerts[0].proven);
}

#[test]
fn repeated_alerts_are_told_once_a_minute() {
    let mut t = Talk::new(RAW, false);
    for _ in 0..5 {
        t.open();
        t.data(0, b"attack-word");
    }
    assert_eq!((t.alerts.len(), t.engine.counters.alerts), (1, 5));
    t.now += 61_000;
    t.open();
    t.data(0, b"attack-word");
    assert_eq!(t.alerts.len(), 2);
}

#[test]
fn memory_stays_within_its_limits() {
    let mut loaded = Loaded::default();
    loaded.add(RAW, 10);
    let limits = Settings {
        prevent: true,
        home: Vec::new(),
        max_flows: 100,
        max_held: 60_000,
        spared: Vec::new(),
    };
    let mut e = Engine::new(loaded.rules, limits);
    let mut dice = Dice(3);
    let mut alerts = Vec::new();
    for i in 0..60_000u32 {
        let data = vec![b'x'; dice.roll(1400)];
        let mut p = tcp(dice.roll(5) == 0, dice.roll(100_000) as u32, 1, ACK, &data);
        p[15] = dice.roll(250) as u8;
        p[19] = dice.roll(4) as u8;
        e.packet(&p, dice.roll(5) == 0, u64::from(i), &mut alerts);
        assert!(e.flows() <= 100 && e.held().0 <= 60_000);
    }
    assert!(e.counters.evicted > 0);
    e.tidy(1_000_000);
    assert_eq!((e.flows(), e.held().0), (0, 0));
}

fn greeting(name: &str) -> Vec<u8> {
    let mut ext = vec![0, 0];
    ext.extend((name.len() as u16 + 5).to_be_bytes());
    ext.extend((name.len() as u16 + 3).to_be_bytes());
    ext.push(0);
    ext.extend((name.len() as u16).to_be_bytes());
    ext.extend(name.bytes());
    let mut hello = vec![3, 3];
    hello.extend([9; 32]);
    hello.extend([0, 0, 2, 0x13, 1, 1, 0]);
    hello.extend(((ext.len() + 6) as u16).to_be_bytes());
    hello.extend([0, 23, 0, 2, 1, 1]); // another extension first
    hello.extend(ext);
    let mut m = vec![1, 0];
    m.extend((hello.len() as u16).to_be_bytes());
    m.extend(hello);
    m
}

fn records(message: &[u8], size: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for part in message.chunks(size) {
        out.extend([0x16, 3, 1]);
        out.extend((part.len() as u16).to_be_bytes());
        out.extend(part);
    }
    out
}

#[test]
fn server_names_are_read_from_pieces() {
    let m = greeting("Bad.Example");
    for size in [1, 5, 30, 1000] {
        let all = records(&m, size);
        assert_eq!(tls_name(&all), Hello::Name(b"bad.example".to_vec()), "{size}");
        let mut t = Talk::new(
            r#"drop tls any any -> any any (tls.sni; content:"bad.example"; endswith; sid:9;)"#,
            true,
        );
        t.open();
        let mut stopped = false;
        for (i, part) in all.chunks(9).enumerate() {
            stopped |= t.data(i as u32 * 9, part) != Verdict::Pass;
        }
        assert!(stopped && t.sids() == [9]);
    }
    for n in 0..m.len() {
        let _ = tls_name(&records(&m[..n], 50));
    }
}

#[test]
fn requests_are_brought_to_one_form() {
    for (from, to) in [
        ("/a//b/./c/../d", "/a/b/d"),
        ("/%2e%2e/%2e%2e/etc/passwd", "/../../etc/passwd"),
        ("/x/%2E./cgi%2dbin/", "/cgi-bin/"),
        ("http://host:80/a?b=%41&c=../..", "/a?b=A&c=../.."),
        ("/%zz%4", "/%zz%4"),
        ("", "/"),
    ] {
        assert_eq!(String::from_utf8_lossy(&normal(from.as_bytes())), to);
    }
    assert_eq!(decode(b"a+b%26", true, false), b"a b&");
}

#[test]
fn dns_questions() {
    let mut q = vec![1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3];
    q.extend(b"Bad\x07example\x00\x00\x01\x00\x01");
    assert_eq!(dns_name(&q).unwrap(), b"bad.example");
    let mut t = Talk::new(
        r#"alert dns any any -> any any (dns.query; content:"bad.example"; startswith; endswith; sid:3;)"#,
        false,
    );
    t.send(&udp(53, &q), false);
    assert_eq!(t.sids(), [3]);
    for n in 0..q.len() {
        let _ = dns_name(&q[..n]);
    }
}

#[test]
fn expressions() {
    let no = Flags::default();
    let i = Flags { nocase: true, ..no };
    for (re, flags, text, want) in [
        ("abc", no, "xxabc", Some(5)),
        ("^abc", no, "xabc", None),
        ("a.c$", no, "xxabc\n", Some(5)),
        ("A[^b-d]+E", i, "a--bae a..e", Some(11)),
        ("(?:ab|cd){2,3}x", no, "abcdabx", Some(7)),
        ("(?:ab|cd){2,3}x", no, "abx", None),
        ("a{0,2}b", no, "aaab", Some(4)),
        (r"\bcat\b", no, "concat cat", Some(10)),
        (r"\x41\d\s[\w.-]+", no, "A1 b", Some(4)),
        ("(?i)abc", no, "ABC", Some(3)),
        ("a|", no, "zzz", Some(0)),
        ("[]a]b", no, "]b", Some(2)),
        ("x{,3}", no, "x{,3}", Some(5)),
        ("(a*)*b", no, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaac", None),
    ] {
        assert_eq!(
            Regex::new(re.as_bytes(), flags)
                .unwrap()
                .find_end(text.as_bytes(), 0, &mut 1_000_000),
            want,
            "{re}"
        );
    }
    for bad in [
        "(",
        ")",
        "[a",
        "a**",
        "(?=a)",
        r"\1",
        "a{2000}",
        "(?:a{100}){100}",
        "*a",
        "[b-a]",
        r"a\",
        "a++",
    ] {
        assert!(Regex::new(bad.as_bytes(), no).is_err(), "{bad}");
    }
}

#[test]
fn an_expression_cannot_take_long() {
    let r = Regex::new(b"(?:a?){200}(?:.*b){20}", Flags::default()).unwrap();
    let start = std::time::Instant::now();
    r.find_end(&vec![b'a'; 1 << 20], 0, &mut 1_000_000);
    assert!(start.elapsed().as_secs() < 2);
}

#[test]
fn an_alert_is_correct_json() {
    let mut t = Talk::new(WEB, true);
    t.open();
    t.data(
        0,
        b"POST /cgi-bin/run\"\\\x01\xff HTTP/1.1\r\nHost: a\"b\r\nContent-Length: 8\r\n\r\ncmd=wget",
    );
    let a = &t.alerts[0];
    let line = as_json(a, &t.engine.rules[a.rule as usize], 12.5);
    assert!(
        line.contains(r#""hostname":"a\"b","url":"/cgi-bin/run\"\\\u0001\u00ff""#),
        "{line}"
    );
    assert!(line.contains(r#""src_ip":"203.0.113.5""#) && line.contains(r#""action":"blocked""#));
    assert!(line.contains(r#""proven":true"#) && a.proto == Proto::Tcp);
}

/// Damaged packets and streams of all kinds: nothing may panic.
#[test]
fn nothing_damaged_panics() {
    let rounds = std::env::var("ROUNDS")
        .ok()
        .and_then(|r| r.parse().ok())
        .unwrap_or(60_000);
    let mut dice = Dice(
        std::env::var("SEED")
            .ok()
            .and_then(|r| r.parse().ok())
            .unwrap_or(99),
    );
    let rules = format!("{RAW}\n{WEB}\nalert tls any any -> any any (tls.sni; content:\"bad\"; sid:3;)");
    let mut t = Talk::new(&rules, true);
    let samples = [
        LONG.to_vec(),
        records(&greeting("bad.example"), 40),
        b"HTTP/1.1 200 OK\r\n\r\nattack-wo".to_vec(),
    ];
    // Whole streams, some longer than what is kept, put together from parts.
    let parts: [&[u8]; 12] = [
        LONG,
        b"\r\n",
        b"\n\n",
        b"GET /cgi-bin/run?cmd=wget HTTP/1.1\r\n",
        b"POST /a HTTP/1.1\nTransfer-Encoding: chunked\n\n",
        b"Host: a\r\nCookie: b\r\n",
        b"1\r\nA\r\n",
        b"0\r\n\r\n",
        b"Content-Length: 90\r\n",
        b"attack-word ",
        &[b'x'; 900],
        b"HTTP/1.1 200 OK\r\n",
    ];
    for _ in 0..rounds / 300 {
        t.open();
        t.now += 1000;
        let mut at = 0;
        for _ in 0..40 {
            let mut data = Vec::new();
            for _ in 0..1 + dice.roll(6) {
                data.extend(parts[dice.roll(parts.len())]);
            }
            data.truncate(1 + dice.roll(1400));
            t.data(at, &data);
            at += data.len() as u32;
        }
        t.send(&tcp(false, 1001 + at, 5001, 4, b""), false);
        t.alerts.clear();
    }
    for _ in 0..rounds {
        let s = &samples[dice.roll(samples.len())];
        let from = dice.roll(s.len());
        let mut data = s[from..from + dice.roll(s.len() - from + 1)].to_vec();
        for _ in 0..dice.roll(3) {
            if !data.is_empty() {
                let at = dice.roll(data.len());
                data[at] = dice.roll(256) as u8;
            }
        }
        let flags = if dice.roll(20) == 0 {
            dice.roll(64) as u8
        } else {
            ACK
        };
        let reply = dice.roll(4) == 0;
        let seq = if dice.roll(30) == 0 {
            u32::MAX - 20
        } else {
            1001 + dice.roll(400) as u32
        };
        let mut p = tcp(reply, seq, 5001, flags, &data);
        p[15] = dice.roll(40) as u8;
        if dice.roll(10) == 0 {
            let at = dice.roll(p.len());
            p[at] = dice.roll(256) as u8;
            p.truncate(dice.roll(p.len() + 1));
        }
        t.now += [0, 1, 5000][dice.roll(3)];
        if let Verdict::Reset(seq) = t.send(&p, reply) {
            assert!(into_reset(&p, seq).is_some());
        }
        t.alerts.clear();
    }
}
