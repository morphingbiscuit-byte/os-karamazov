//! Follows connections and decides about each packet.

use crate::flows::{Flows, Key};
use crate::http::{self, Event, Hello, Message};
use crate::packet::{self, Endpoint, Packet, Proto, ACK, FIN, SYN};
use crate::rules::{App, Buffer, Content, Net, Places, Ports, Rule, Test, Way};
use crate::search::Search;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hash, Hasher};

/// The last part of a stream that is kept for contents that span packets and to compare repeated data.
const MAX_RAW: usize = 4 * 1024;
/// A TLS greeting can be longer than that.
const MAX_HELLO: usize = 16 * 1024;
/// Data that arrived before the data in front of it.
const MAX_AHEAD: usize = 24 * 1024;
const MAX_AHEAD_PARTS: usize = 24;
/// Bytes marked as urgent that may be on their way.
const MAX_MARKS: usize = 256;
const MAX_STARTS: usize = 8;
/// After so many bytes, a second reading of repeated data ends.
const MAX_AGAIN: u64 = 64 * 1024;
/// Protocols between routers, which sign their packets.
const SIGNED_PORTS: [u16; 3] = [179, 639, 646];
/// How long a gap may stay before the search goes on behind it.
const GAP_MS: u64 = 1000;
/// Further away than this from the expected place, data does not belong to what was read.
const FAR: i32 = 1 << 20;
/// The first byte of an encrypted connection.
const TLS: u8 = 22;
const MAX_PENDING: usize = 24;
/// Expressions cost the most, and a sender can choose what they cost. So there is a limit for one packet, and one for
/// all packets of a time, which leaves most of the processor to everything else. One step takes a few nanoseconds.
const PACKET_STEPS: u32 = 500_000;
const STEPS_PER_MS: u32 = 12_000;
const MOST_STEPS: u32 = 4_000_000;
/// The most bytes of compressed bodies that are unpacked for one packet, for each millisecond, and at once.
const PACKET_UNPACKED: usize = 128 * 1024;
const UNPACKED_PER_MS: usize = 2 * 1024;
const MOST_UNPACKED: usize = 1024 * 1024;
/// Most comparisons for one rule and packet.
const MAX_TRIES: u32 = 20_000;
const REPEAT_MS: u64 = 60_000;
const HANDSHAKES: usize = 2048;
const TOLD: usize = 1024;
const PIECE: usize = 2048;

#[derive(Clone, Debug)]
pub struct Settings {
    /// Hold back what a `drop` rule matches. Off: only report.
    pub prevent: bool,
    pub home: Vec<Net>,
    pub max_flows: usize,
    /// Most memory for the contents of connections, in bytes.
    pub max_held: usize,
    /// Connections with these addresses are reported and never cut off.
    pub spared: Vec<Net>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    /// The packet disappears.
    Drop,
    /// The packet goes on as a TCP reset with this sequence number.
    Reset(u32),
}

#[derive(Clone, Debug)]
pub struct Alert {
    pub rule: u32,
    pub proto: Proto,
    pub src: Endpoint,
    pub dst: Endpoint,
    /// The other side has shown that it receives what is sent to its address.
    pub proven: bool,
    pub blocked: bool,
    pub app: App,
    pub host: Vec<u8>,
    pub target: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Counters {
    pub packets: u64,
    pub bytes: u64,
    pub unreadable: u64,
    pub tested: u64,
    pub alerts: u64,
    pub blocked: u64,
    /// Repeated data that differed from what came first.
    pub conflicts: u64,
    pub gaps: u64,
    pub evicted: u64,
    /// Packets for which not every rule was tested, because traffic made up for that purpose cost too much.
    pub skipped: u64,
}

#[derive(Clone, Default)]
struct Half {
    next: Option<u32>,
    /// The last bytes of the stream, and how many bytes came before them.
    raw: Vec<u8>,
    base: u64,
    ahead: Vec<(u32, Vec<u8>)>,
    ahead_since: u64,
    http: Option<Box<Message>>,
    /// Where the latest messages began.
    starts: Vec<u64>,
    decided: bool,
    tls: bool,
    pending: Vec<u32>,
    fired: Vec<u32>,
    /// The latest clock value of data that came in order. The receiver throws older data away.
    stamp: Option<u32>,
    /// Where the stream ends.
    end: Option<u32>,
    /// A second reading: from a gap that was left open, or of repeated data that is too old to compare.
    again: Option<Box<Half>>,
    /// In detect: a reading that contains what most receivers throw away, and the latest version of data that differs.
    other: Option<Box<Half>>,
    /// Data far away from the expected place: most often another connection that uses the same ports.
    far: Option<Box<Half>>,
    /// The places that were stopped because they differed from what was read, from the first to the last one.
    refused: Option<(u32, u32)>,
    /// The places of bytes marked as urgent that did not come yet, and a reading without such bytes.
    marks: Vec<u32>,
    bare: Option<Box<Half>>,
    /// This second reading knows the stream from its beginning.
    whole: bool,
    /// How much of the stream was over when this reading began.
    since: u64,
}

struct Flow {
    halves: [Half; 2],
    proven: bool,
    quiet: bool,
    /// Where the caller's data began, if it is not read any more because it is encrypted.
    encrypted: Option<u32>,
    /// Both sides agreed to send clock values, or it is not known. Without that, a receiver ignores them.
    clocks: bool,
    /// Set when the connection was cut: the direction and the place of the first byte that was held back.
    cut: Option<(bool, u32)>,
}

impl Half {
    fn held(&self) -> usize {
        self.raw.capacity()
            + self.ahead.iter().map(|a| a.1.capacity() + 32).sum::<usize>()
            + self
                .http
                .as_ref()
                .map_or(0, |h| h.bytes() + std::mem::size_of::<Message>())
            + (self.pending.capacity() + self.fired.capacity() + self.marks.capacity()) * 4
            + self.starts.capacity() * 8
            + [&self.again, &self.other, &self.far, &self.bare]
                .into_iter()
                .flatten()
                .map(|a| a.held() + std::mem::size_of::<Half>())
                .sum::<usize>()
    }

    /// The same place in the stream and all that was read, without the other readings.
    fn copy(&self) -> Half {
        Half {
            next: self.next,
            raw: self.raw.clone(),
            base: self.base,
            ahead: self.ahead.clone(),
            ahead_since: self.ahead_since,
            http: self.http.clone(),
            starts: self.starts.clone(),
            decided: self.decided,
            tls: self.tls,
            pending: self.pending.clone(),
            fired: self.fired.clone(),
            stamp: self.stamp,
            end: self.end,
            marks: self.marks.clone(),
            bare: self.bare.clone(),
            since: self.base,
            ..Half::default()
        }
    }

    /// Bytes that never came.
    fn skip(&mut self, gap: u32) {
        self.base += self.raw.len() as u64 + u64::from(gap);
        self.raw.clear();
        if let Some(h) = &mut self.http {
            h.skip(u64::from(gap));
        }
        if let Some(b) = &mut self.bare {
            b.skip(gap);
        }
    }

    /// Whether other data was read for the same place, or waits for it.
    fn contradicts(&self, p: &Packet) -> bool {
        let old = self.next.map_or(0, |n| n.wrapping_sub(p.seq) as i32);
        let old = usize::try_from(old).unwrap_or(0);
        differs(self, &p.payload[..old.min(p.payload.len())], old) || ahead_differs(self, p)
    }

    /// Data that differed was stopped. It stays stopped when it comes so late that it cannot be compared any more.
    fn refuse(&mut self, p: &Packet) {
        let end = p.seq.wrapping_add(p.payload.len() as u32);
        let (a, b) = self.refused.unwrap_or((p.seq, end));
        let first = if p.seq.wrapping_sub(a) as i32 <= 0 {
            p.seq
        } else {
            a
        };
        let last = if end.wrapping_sub(b) as i32 >= 0 { end } else { b };
        self.refused = Some((first, last));
    }

    fn was_refused(&self, p: &Packet) -> bool {
        let end = p.seq.wrapping_add(p.payload.len() as u32);
        self.refused
            .is_some_and(|(a, b)| end.wrapping_sub(a) as i32 > 0 && b.wrapping_sub(p.seq) as i32 > 0)
    }

    fn mark(&mut self, place: u32) {
        let new = self.next.map_or(true, |n| place.wrapping_sub(n) as i32 >= 0);
        if new && self.marks.len() < MAX_MARKS && !self.marks.contains(&place) {
            self.marks.push(place);
        }
        for a in [&mut self.again, &mut self.other].into_iter().flatten() {
            a.mark(place);
        }
    }

    fn clear(&mut self) {
        *self = Half {
            next: self.next,
            decided: true,
            ..Half::default()
        };
    }
}

impl Flow {
    fn new(proven: bool, client: Option<u32>, server: Option<u32>) -> Flow {
        let half = |next| Half {
            next,
            ..Half::default()
        };
        Flow {
            halves: [half(client), half(server)],
            proven,
            quiet: false,
            encrypted: None,
            clocks: true,
            cut: None,
        }
    }
}

/// Everything a rule can look at.
struct View<'a> {
    src: Endpoint,
    dst: Endpoint,
    src_home: bool,
    dst_home: bool,
    reply: bool,
    proto: Proto,
    size: usize,
    raw: &'a [u8],
    base: u64,
    http: Option<&'a Message>,
    decoded: &'a [u8],
    tls: Option<&'a [u8]>,
    dns: Option<&'a [u8]>,
}

impl<'a> View<'a> {
    fn get(&self, b: Buffer) -> Option<(&'a [u8], u64)> {
        if b == Buffer::Raw {
            return Some((self.raw, self.base));
        }
        let request = self.http.filter(|h| !h.response());
        let response = self.http.filter(|h| h.response());
        let headers = matches!(
            b,
            Buffer::Host
                | Buffer::UserAgent
                | Buffer::Cookie
                | Buffer::Header
                | Buffer::Body
                | Buffer::BodyDecoded
        );
        if headers && self.http.is_some_and(|h| !h.has_headers()) {
            return None;
        }
        let part = match b {
            Buffer::Raw => Some(self.raw),
            Buffer::Method => request.map(Message::method),
            Buffer::Uri => request.map(|h| h.uri.as_slice()),
            Buffer::UriRaw => request.map(Message::target),
            Buffer::Host => request.map(Message::host),
            Buffer::UserAgent => request.map(Message::agent),
            Buffer::Cookie => request.map(Message::cookie),
            Buffer::Header => self.http.map(Message::headers),
            Buffer::Body => self.http.map(|h| h.body.as_slice()),
            Buffer::BodyDecoded => request.map(|_| self.decoded),
            Buffer::StatusCode => response.map(Message::status),
            Buffer::StatusLine => response.map(Message::first_line),
            Buffer::DnsQuery => self.dns,
            Buffer::TlsName => self.tls,
        };
        part.map(|p| (p, 0))
    }

    fn app(&self) -> App {
        if self.http.is_some() {
            App::Http
        } else if self.tls.is_some() {
            App::Tls
        } else if self.dns.is_some() {
            App::Dns
        } else {
            App::Any
        }
    }

    /// `steps`: the work that expressions may still cost. `streams`: which rules match the stream itself, by number.
    fn matches(&self, id: u32, rule: &Rule, steps: &mut u32, streams: &mut Vec<(u32, bool)>) -> bool {
        let way = match rule.way {
            Way::Any => true,
            Way::ToServer => !self.reply,
            Way::ToClient => self.reply,
        };
        let ends = |from: &Places, from_ports: &Ports, to: &Places, to_ports: &Ports| {
            from_ports.has(self.src.port)
                && to_ports.has(self.dst.port)
                && from.has(&self.src.ip, self.src_home)
                && to.has(&self.dst.ip, self.dst_home)
        };
        way && rule.proto.map_or(true, |p| p == self.proto)
            && (rule.app == App::Any || rule.app == self.app())
            && rule.packet_size.map_or(true, |r| r.has(self.size))
            && (ends(&rule.from, &rule.from_ports, &rule.to, &rule.to_ports)
                || (rule.both_ways && ends(&rule.to, &rule.to_ports, &rule.from, &rule.from_ports)))
            && rule.tests.iter().all(|(b, tests)| {
                let known = streams.binary_search_by_key(&id, |s| s.0);
                if let (Buffer::Raw, Ok(at)) = (b, known) {
                    return streams[at].1;
                }
                let mut work = Work {
                    tries: MAX_TRIES,
                    steps: *steps,
                };
                let all = self
                    .get(*b)
                    .is_some_and(|(data, base)| all_match(tests, data, base, 0, &mut work));
                *steps = work.steps;
                if let (Buffer::Raw, Err(at)) = (b, known) {
                    streams.insert(at, (id, all));
                }
                all
            })
    }
}

fn same(there: &[u8], c: &Content) -> bool {
    if c.nocase {
        there.eq_ignore_ascii_case(&c.bytes)
    } else {
        there == c.bytes
    }
}

/// What a rule may still cost.
struct Work {
    /// Places to look at. Set to 0 when no other place could change the result.
    tries: u32,
    steps: u32,
}

/// `after`: where the match before ended. `base`: how many bytes of the stream came before `data`.
fn all_match(tests: &[Test], data: &[u8], base: u64, after: usize, work: &mut Work) -> bool {
    let Some((test, rest)) = tests.split_first() else {
        return true;
    };
    if !test.relative() {
        // This test and those behind it do not depend on where the ones before matched.
        let all = rest_matches(test, rest, data, base, after, work);
        if !all {
            work.tries = 0;
        }
        return all;
    }
    rest_matches(test, rest, data, base, after, work)
}

fn rest_matches(test: &Test, rest: &[Test], data: &[u8], base: u64, after: usize, work: &mut Work) -> bool {
    let goes_on = |after: usize, work: &mut Work| all_match(rest, data, base, after, work);
    match test {
        Test::Size(range) => range.has(data.len()) && goes_on(after, work),
        Test::DataAt {
            distance,
            negated,
            relative,
        } => {
            let at = distance + if *relative { after } else { 0 };
            let there = if *relative {
                at < data.len()
            } else {
                (at as u64) < base + data.len() as u64
            };
            there != *negated && goes_on(after, work)
        }
        Test::Regex {
            regex,
            negated,
            relative,
        } => {
            let part = if *relative {
                &data[after.min(data.len())..]
            } else {
                data
            };
            let end = regex.find_end(part, 0, &mut work.steps);
            if work.steps == 0 {
                work.tries = 0;
                return false;
            }
            match end {
                Some(e) => !negated && goes_on(e + if *relative { after } else { 0 }, work),
                None => *negated && goes_on(after, work),
            }
        }
        Test::Content(c) => {
            let len = c.bytes.len();
            // The first and the last place where it may begin.
            let (mut low, mut high) = (0i64, data.len() as i64 - len as i64);
            if c.relative() {
                low = after as i64 + i64::from(c.distance.unwrap_or(0));
                if let Some(within) = c.within {
                    high = high.min(low + within as i64 - len as i64);
                }
            }
            if c.offset > 0 || c.depth.is_some() {
                // These count from the start of the stream.
                low = low.max(c.offset as i64 - base as i64);
                if let Some(depth) = c.depth {
                    high = high.min((c.offset + depth) as i64 - len as i64 - base as i64);
                }
            }
            if c.at_end {
                low = low.max(data.len() as i64 - len as i64);
            }
            let next_is_relative = rest.first().is_some_and(Test::relative);
            let mut at = low.max(0);
            while at <= high {
                let start = at as usize;
                work.tries = work.tries.saturating_sub(1);
                if work.tries == 0 {
                    return false;
                }
                // Skip quickly to the next place with the right first byte.
                let first = c.bytes[0];
                let Some(skip) = data[start..=high as usize]
                    .iter()
                    .position(|&b| b == first || (c.nocase && b.to_ascii_lowercase() == first))
                else {
                    break;
                };
                work.tries = work.tries.saturating_sub(skip as u32 / 16);
                let start = start + skip;
                if same(&data[start..start + len], c) {
                    if c.negated {
                        return false;
                    }
                    if goes_on(start + len, work) {
                        return true;
                    }
                    if !next_is_relative {
                        return false; // another place would not change the rest
                    }
                }
                at = start as i64 + 1;
            }
            c.negated && goes_on(after, work)
        }
    }
}

/// What the answer of a server to a new connection says.
#[derive(Clone, Copy)]
struct Greeting {
    key: Key,
    /// The next number that each side will use.
    client: u32,
    server: u32,
    /// The clock value of the client.
    clock: Option<u32>,
}

pub struct Engine {
    pub rules: Vec<Rule>,
    search: Search,
    settings: Settings,
    flows: Flows<Flow>,
    handshakes: Vec<Option<Greeting>>,
    told: Vec<(u64, u64)>,
    hasher: RandomState,
    /// Work that expressions may cost now, and when it was last topped up.
    steps: u32,
    room: usize,
    steps_since: u64,
    pub counters: Counters,
}

/// What one packet led to, before it is told.
struct Found {
    rules: Vec<u32>,
    app: App,
    host: Vec<u8>,
    target: Vec<u8>,
}

/// The parts of the engine that do not change while a packet is read.
struct Matcher<'a> {
    rules: &'a [Rule],
    search: &'a Search,
    tested: u64,
    steps: u32,
    /// Whether the parts of a rule that look at the stream itself match. This holds until more of the stream is read,
    /// however many messages are in it.
    streams: Vec<(u32, bool)>,
    /// What may still be unpacked, and whether that was not enough.
    room: usize,
    short: bool,
    found: Vec<u32>,
    app: App,
    host: Vec<u8>,
    target: Vec<u8>,
}

impl Matcher<'_> {
    fn scan(&self, b: Buffer, data: &[u8], from: usize, out: &mut Vec<u32>) {
        self.search.scan(self.rules, b, data, from, |rule| {
            if !out.contains(&rule) {
                out.push(rule);
            }
        });
    }

    /// Tests the rules in `candidates` and those that were nearly complete before.
    fn test(&mut self, view: &View, mut candidates: Vec<u32>, pending: &mut Vec<u32>, fired: &mut Vec<u32>) {
        let new = candidates.len();
        for p in pending.iter() {
            if !candidates.contains(p) {
                candidates.push(*p);
            }
        }
        for (i, rule) in candidates.into_iter().enumerate() {
            if fired.contains(&rule) {
                continue;
            }
            let known = self.streams.binary_search_by_key(&rule, |s| s.0);
            let hopeless = known.is_ok_and(|at| !self.streams[at].1);
            self.tested += u64::from(!hopeless);
            if !hopeless
                && view.matches(
                    rule,
                    &self.rules[rule as usize],
                    &mut self.steps,
                    &mut self.streams,
                )
            {
                pending.retain(|p| *p != rule);
                if fired.len() < MAX_PENDING {
                    fired.push(rule);
                }
                if self.found.is_empty() {
                    self.app = view.app();
                    if let Some(h) = view.http {
                        self.host = h.host()[..h.host().len().min(256)].to_vec();
                        self.target = h.target()[..h.target().len().min(512)].to_vec();
                    } else if let Some(name) = view.tls.or(view.dns) {
                        self.host = name.to_vec();
                    }
                }
                self.found.push(rule);
            } else if i < new && !pending.contains(&rule) {
                if pending.len() >= MAX_PENDING {
                    pending.remove(0);
                }
                pending.push(rule);
            }
        }
    }

    /// New data that continues the stream of one direction. Returns true if nothing more needs to be read.
    fn stream(&mut self, half: &mut Half, view: &View, data: &[u8]) -> bool {
        for piece in data.chunks(PIECE) {
            if self.piece(half, view, piece) {
                return true;
            }
        }
        false
    }

    fn piece(&mut self, half: &mut Half, view: &View, piece: &[u8]) -> bool {
        let limit = if half.tls { MAX_HELLO } else { MAX_RAW };
        if half.raw.len() + piece.len() > limit {
            let excess = half.raw.len() + piece.len() - limit / 2;
            let excess = excess.min(half.raw.len());
            half.raw.drain(..excess);
            half.base += excess as u64;
        }
        let from = half.raw.len();
        half.raw.extend_from_slice(piece);
        let mut unread = 0..0;
        let mut quiet = false;
        if !half.decided && half.base == 0 {
            if view.reply && http::is_tls(&half.raw) == Some(true) {
                return true;
            }
            half.tls = !view.reply && http::is_tls(&half.raw) == Some(true);
            let http = if view.reply {
                http::is_response(&half.raw)
            } else {
                http::is_request(&half.raw)
            };
            if http == Some(true) {
                half.http = Some(Box::new(Message::new(view.reply)));
                unread = 0..half.raw.len();
            }
            half.decided = half.tls || http.is_some();
        } else if half.http.is_some() {
            unread = from..half.raw.len();
        }

        let Half {
            raw,
            base,
            http,
            starts,
            pending,
            fired,
            tls,
            ..
        } = half;
        let mut name = None;
        if *tls {
            match http::tls_name(raw) {
                Hello::Partial if raw.len() < MAX_HELLO / 2 => {}
                Hello::Name(n) => {
                    name = Some(n);
                    quiet = true;
                }
                _ => quiet = true,
            }
        }
        self.streams.clear();
        let mut hits = Vec::new();
        self.scan(Buffer::Raw, raw, from, &mut hits);
        if let Some(n) = &name {
            self.scan(Buffer::TlsName, n, 0, &mut hits);
        }
        let view = View {
            raw,
            base: *base,
            tls: if *tls {
                Some(name.as_deref().unwrap_or(b""))
            } else {
                None
            },
            ..*view
        };
        let Some(message) = http else {
            if !hits.is_empty() || !pending.is_empty() {
                self.test(&view, hits, pending, fired);
            }
            return quiet;
        };
        while unread.start < unread.end {
            if message.over() {
                if starts.len() >= MAX_STARTS {
                    starts.remove(0);
                }
                starts.push(*base + unread.start as u64);
            }
            let (read, event) = message.read(&raw[unread.clone()]);
            unread.start += read;
            let (mut decoded, mut packed) = (Vec::new(), Vec::new());
            match event {
                Event::Nothing => break,
                Event::Line | Event::Head => self.scan_head(message, &view, &mut hits),
                Event::Body(from) => {
                    if message.is_packed() {
                        packed = message.body[from..].to_vec();
                    }
                    decoded = self.scan_body(message, &view, from, !pending.is_empty(), &mut hits);
                }
            }
            if !hits.is_empty() || !pending.is_empty() {
                let view = View {
                    http: Some(message),
                    decoded: &decoded,
                    ..view
                };
                self.test(&view, std::mem::take(&mut hits), pending, fired);
            }
            let mut at = 0;
            while let Some(from) = message.unpack(&packed, &mut at, &mut self.room) {
                decoded = self.scan_body(message, &view, from, !pending.is_empty(), &mut hits);
                if !hits.is_empty() || !pending.is_empty() {
                    let view = View {
                        http: Some(message),
                        decoded: &decoded,
                        ..view
                    };
                    self.test(&view, std::mem::take(&mut hits), pending, fired);
                }
                message.swap();
                self.short |= self.room == 0;
            }
        }
        if !hits.is_empty() {
            let view = View {
                http: Some(message),
                ..view
            };
            self.test(&view, hits, pending, fired);
        }
        false
    }

    /// Searches the body from this place on. Returns the decoded body if rules have to be tested.
    fn scan_body(
        &self,
        message: &Message,
        view: &View,
        from: usize,
        waiting: bool,
        hits: &mut Vec<u32>,
    ) -> Vec<u8> {
        self.scan(Buffer::Body, &message.body, from, hits);
        if view.reply || !self.search.wants(Buffer::BodyDecoded) {
            return Vec::new();
        }
        // Decoding makes nothing longer, and one byte comes from a few at most.
        let old = http::MOST_CODED * self.search.longest(Buffer::BodyDecoded);
        let new = http::decode(&message.body[from.saturating_sub(old)..], true, message.json);
        self.scan(Buffer::BodyDecoded, &new, 0, hits);
        if hits.is_empty() && !waiting {
            return Vec::new();
        }
        http::decode(&message.body, true, message.json)
    }

    fn scan_head(&self, message: &Message, view: &View, hits: &mut Vec<u32>) {
        let view = View {
            http: Some(message),
            ..*view
        };
        for b in [
            Buffer::Method,
            Buffer::Uri,
            Buffer::UriRaw,
            Buffer::Header,
            Buffer::Host,
            Buffer::UserAgent,
            Buffer::Cookie,
            Buffer::StatusCode,
            Buffer::StatusLine,
        ] {
            if self.search.wants(b) {
                if let Some((part, _)) = view.get(b) {
                    self.scan(b, part, 0, hits);
                }
            }
        }
    }

    /// The same for data that begins at `seq`. Bytes marked as urgent are read, and left out in a second reading:
    /// devices do either.
    fn placed(&mut self, half: &mut Half, view: &View, data: &[u8], seq: u32) -> bool {
        if half.bare.is_some() || !half.marks.is_empty() {
            let mut bare = half.bare.take().unwrap_or_else(|| {
                Box::new(Half {
                    marks: Vec::new(),
                    ahead: Vec::new(),
                    ..half.copy()
                })
            });
            let mut places: Vec<usize> = Vec::new();
            half.marks.retain(|m| {
                let at = m.wrapping_sub(seq) as i32;
                if (0..data.len() as i32).contains(&at) {
                    places.push(at as usize);
                }
                at >= data.len() as i32
            });
            places.sort_unstable();
            let mut from = 0;
            for at in places {
                self.stream(&mut bare, view, &data[from..at]);
                from = at + 1;
            }
            self.stream(&mut bare, view, &data[from..]);
            half.bare = Some(bare);
        }
        self.stream(half, view, data)
    }

    /// Reads what continues the stream at `next`, then what waited behind it. Returns true if nothing more needs to
    /// be read.
    fn in_order(&mut self, half: &mut Half, view: &View, new: &[u8], mut next: u32) -> bool {
        let mut quiet = !new.is_empty() && self.placed(half, view, new, next);
        next = next.wrapping_add(new.len() as u32);
        while !quiet {
            let Some(i) = half
                .ahead
                .iter()
                .position(|(seq, _)| next.wrapping_sub(*seq) as i32 >= 0)
            else {
                break;
            };
            let (seq, part) = half.ahead.swap_remove(i);
            if let Some(more) = part.get(next.wrapping_sub(seq) as usize..) {
                quiet = self.placed(half, view, more, next);
                next = next.wrapping_add(more.len() as u32);
            }
        }
        half.next = Some(next);
        if half.end == Some(next) {
            self.finish(half, view);
        }
        quiet
    }

    /// The sender has nothing more to say: an unfinished request is looked at as it is.
    fn finish(&mut self, half: &mut Half, view: &View) {
        let Half {
            raw,
            base,
            http: Some(message),
            pending,
            fired,
            ..
        } = half
        else {
            return;
        };
        if message.finish() == Event::Nothing {
            return;
        }
        self.streams.clear();
        let mut hits = Vec::new();
        let view = View {
            raw,
            base: *base,
            ..*view
        };
        self.scan_head(message, &view, &mut hits);
        if !hits.is_empty() || !pending.is_empty() {
            let view = View {
                http: Some(message),
                ..view
            };
            self.test(&view, hits, pending, fired);
        }
    }

    /// Reads data a second time, in its own order. Returns false if it differs from what came before.
    fn again(&mut self, slot: &mut Option<Box<Half>>, view: &View, p: &Packet) -> bool {
        let new = || {
            Box::new(Half {
                next: Some(p.seq),
                ..Half::default()
            })
        };
        let mut second = slot.take().unwrap_or_else(new);
        let next = second.next.unwrap_or(p.seq);
        let distance = p.seq.wrapping_sub(next) as i32;
        let old = distance.unsigned_abs() as usize;
        let mut fits = !ahead_differs(&second, p);
        if distance > 0 {
            if fits {
                wait(&mut second.ahead, p.seq, p.payload);
            }
        } else if old as u64 <= second.base + second.raw.len() as u64 || second.whole {
            let (seen, more) = p.payload.split_at(old.min(p.payload.len()));
            fits &= !differs(&second, seen, old);
            if fits && !more.is_empty() {
                self.in_order(&mut second, view, more, next);
            }
        } else {
            // From before the place where this reading began: begin there, and keep the rest for later.
            let mut earlier = new();
            earlier.end = second.end;
            earlier.ahead = std::mem::take(&mut second.ahead);
            if second.base == 0 && !second.raw.is_empty() && earlier.ahead.len() < MAX_AHEAD_PARTS {
                let start = next.wrapping_sub(second.raw.len() as u32);
                earlier.ahead.push((start, std::mem::take(&mut second.raw)));
            }
            self.in_order(&mut earlier, view, p.payload, p.seq);
            second = earlier;
        }
        *slot = Some(second);
        fits
    }

    /// A reading in which the latest version of data counts, not the first one.
    fn latest(&mut self, slot: &mut Option<Box<Half>>, view: &View, p: &Packet) {
        let new = |next| {
            Box::new(Half {
                next: Some(next),
                ..Half::default()
            })
        };
        let mut half = slot.take().unwrap_or_else(|| new(p.seq));
        let mut next = half.next.unwrap_or(p.seq);
        let mut distance = p.seq.wrapping_sub(next) as i32;
        if distance.unsigned_abs() > FAR as u32 {
            half = new(p.seq);
            (next, distance) = (p.seq, 0);
        }
        if ahead_differs(&half, p) {
            for (seq, part) in &mut half.ahead {
                let shift = p.seq.wrapping_sub(*seq) as i32;
                let to = usize::try_from(shift).unwrap_or(0);
                let from = usize::try_from(-i64::from(shift)).unwrap_or(0);
                for (a, b) in part.iter_mut().skip(to).zip(p.payload.iter().skip(from)) {
                    *a = *b;
                }
            }
        }
        if distance > 0 {
            wait(&mut half.ahead, p.seq, p.payload);
        } else {
            let old = distance.unsigned_abs() as usize;
            let (seen, more) = p.payload.split_at(old.min(p.payload.len()));
            if old > half.raw.len() || differs(&half, seen, old) {
                // Back to this place, with what was read before it.
                let before = &half.raw[..half.raw.len().saturating_sub(old)];
                let begins = |s: &&u64| (half.base..=half.base + before.len() as u64).contains(*s);
                let start = half
                    .starts
                    .iter()
                    .rev()
                    .find(begins)
                    .map_or(0, |s| (s - half.base) as usize);
                let mut second = new(p.seq);
                second.ahead = std::mem::take(&mut half.ahead);
                second.end = half.end;
                self.stream(&mut second, view, &before[start..]);
                self.in_order(&mut second, view, p.payload, p.seq);
                half = second;
            } else if !more.is_empty() {
                self.in_order(&mut half, view, more, next);
            }
        }
        *slot = Some(half).filter(|h| h.base - h.since <= MAX_AGAIN);
    }

    /// Data that cannot be put in its place is still searched by itself.
    fn alone(&mut self, view: &View, data: &[u8]) {
        let mut half = Half::default();
        self.stream(&mut half, view, data);
    }
}

impl Engine {
    pub fn new(rules: Vec<Rule>, settings: Settings) -> Engine {
        let search = Search::new(&rules);
        Engine {
            search,
            flows: Flows::new(settings.max_flows),
            settings,
            rules,
            handshakes: vec![None; HANDSHAKES],
            told: vec![(0, 0); TOLD],
            hasher: RandomState::new(),
            steps: MOST_STEPS,
            steps_since: 0,
            room: MOST_UNPACKED,
            counters: Counters::default(),
        }
    }

    pub fn flows(&self) -> usize {
        self.flows.len()
    }

    /// Bytes held for contents of connections, and for the search tables.
    pub fn held(&self) -> (usize, usize) {
        (self.flows.held, self.search.bytes())
    }

    /// Counts the work that one packet has cost.
    fn spend(&mut self, tested: u64, left: (u32, usize, bool)) {
        self.counters.tested += tested;
        self.steps -= PACKET_STEPS.min(self.steps) - left.0;
        self.room -= PACKET_UNPACKED.min(self.room) - left.1;
        self.counters.skipped += u64::from(left.0 == 0 || left.2);
    }

    fn hash(&self, what: impl Hash) -> u64 {
        let mut h = self.hasher.build_hasher();
        what.hash(&mut h);
        h.finish()
    }

    fn home(&self, ip: &[u8; 16]) -> bool {
        self.settings.home.iter().any(|n| n.has(ip))
    }

    /// `reply`: the packet comes from the side that was called. `now`: milliseconds of a clock that never goes back.
    #[allow(clippy::too_many_lines)]
    pub fn packet(&mut self, data: &[u8], reply: bool, now: u64, alerts: &mut Vec<Alert>) -> Verdict {
        self.counters.packets += 1;
        let more = now.saturating_sub(self.steps_since).min(1000) as u32 * STEPS_PER_MS;
        self.steps = self.steps.saturating_add(more).min(MOST_STEPS);
        let more = now.saturating_sub(self.steps_since).min(1000) as usize * UNPACKED_PER_MS;
        self.room = (self.room + more).min(MOST_UNPACKED);
        self.steps_since = now;
        let Some(mut p) = packet::parse(data) else {
            self.counters.unreadable += 1;
            return Verdict::Pass;
        };
        self.counters.bytes += p.payload.len() as u64;
        let (client, server) = if reply { (p.dst, p.src) } else { (p.src, p.dst) };
        let key = Key { client, server };
        let client_home = self.home(&client.ip);
        let server_home = self.home(&server.ip);
        let (src_home, dst_home) = if reply {
            (server_home, client_home)
        } else {
            (client_home, server_home)
        };
        let view = View {
            src: p.src,
            dst: p.dst,
            src_home,
            dst_home,
            reply,
            proto: p.proto,
            size: p.payload.len(),
            raw: p.payload,
            base: 0,
            http: None,
            decoded: b"",
            tls: None,
            dns: None,
        };
        let mut m = Matcher {
            rules: &self.rules,
            search: &self.search,
            tested: 0,
            steps: PACKET_STEPS.min(self.steps),
            streams: Vec::new(),
            room: PACKET_UNPACKED.min(self.room),
            short: false,
            found: Vec::new(),
            app: App::Any,
            host: Vec::new(),
            target: Vec::new(),
        };
        if p.proto == Proto::Udp {
            let name = if server.port == 53 {
                http::dns_name(p.payload)
            } else {
                None
            };
            let mut hits = Vec::new();
            m.scan(Buffer::Raw, p.payload, 0, &mut hits);
            if let Some(n) = &name {
                m.scan(Buffer::DnsQuery, n, 0, &mut hits);
            }
            m.test(
                &View {
                    dns: name.as_deref(),
                    ..view
                },
                hits,
                &mut Vec::new(),
                &mut Vec::new(),
            );
            let (tested, left) = (m.tested, (m.steps, m.room, m.short));
            let found = Found {
                rules: m.found,
                app: m.app,
                host: m.host,
                target: m.target,
            };
            self.spend(tested, left);
            // Anyone can write any sender on a single packet.
            return if self.tell(&p, found, false, now, alerts) {
                Verdict::Drop
            } else {
                Verdict::Pass
            };
        }
        if p.flags & SYN != 0 {
            if reply && p.flags & ACK != 0 {
                let at = self.hash(key) as usize % HANDSHAKES;
                self.handshakes[at] = Some(Greeting {
                    key,
                    client: p.ack,
                    server: p.seq.wrapping_add(1),
                    clock: p.echo,
                });
            }
            if reply || p.flags & ACK != 0 || p.payload.is_empty() {
                return Verdict::Pass;
            }
            // Data in the first packet of all (TCP Fast Open).
            p.seq = p.seq.wrapping_add(1);
            self.flows.insert(key, Flow::new(false, Some(p.seq), None), now);
        }
        if !reply {
            let at = self.hash(key) as usize % HANDSHAKES;
            // The number of the server's answer, repeated by the client, shows a new connection and that the client
            // really receives what is sent to its address. A later part may overtake the first one.
            if let Some(g) = self.handshakes[at]
                .filter(|g| g.key == key && g.server == p.ack && p.seq.wrapping_sub(g.client) < FAR as u32)
            {
                self.handshakes[at] = None;
                let took_first =
                    |f: &Flow| !f.proven && f.cut.is_none() && f.halves[0].next == Some(g.client);
                if !self.flows.get(&key, now).is_some_and(|f| took_first(f)) {
                    let flow = Flow::new(true, Some(g.client), Some(g.server));
                    self.flows.insert(key, flow, now);
                }
                if let Some(f) = self.flows.get(&key, now) {
                    f.proven = true;
                    f.halves[1].next = Some(g.server);
                    f.halves[0].stamp = g.clock;
                    f.clocks = g.clock.is_some();
                }
            }
        }
        let fresh = match self.flows.get(&key, now) {
            None => true,
            Some(Flow {
                cut: Some((way, seq)),
                ..
            }) if *way == reply => (p.seq.wrapping_sub(*seq) as i32).unsigned_abs() > FAR as u32,
            _ => false,
        };
        if fresh {
            let other = (p.flags & ACK != 0).then_some(p.ack);
            let (c, s) = if reply {
                (other, Some(p.seq))
            } else {
                (Some(p.seq), other)
            };
            self.flows.insert(key, Flow::new(false, c, s), now);
        }
        let prevent = self.settings.prevent;
        let Some(flow) = self.flows.get(&key, now) else {
            return Verdict::Pass;
        };
        if let Some((way, seq)) = flow.cut {
            return Verdict::Reset(if way == reply { seq } else { p.seq });
        }
        if let Some(start) = flow.encrypted.filter(|_| !reply) {
            // The receiver may have missed the greeting. What takes its place must not begin differently.
            let at = start.wrapping_sub(p.seq) as usize;
            if p.payload.get(at).is_some_and(|&b| b != TLS) {
                self.counters.conflicts += 1;
                if prevent {
                    return Verdict::Drop;
                }
                *flow = Flow::new(flow.proven, Some(start), None);
            }
        }
        if flow.quiet {
            return Verdict::Pass;
        }
        let proven = flow.proven || client_home;
        let clocks = flow.clocks;
        let half = &mut flow.halves[usize::from(reply)];
        let expected = half.next.unwrap_or(p.seq);
        let distance = p.seq.wrapping_sub(expected) as i32;
        // How far the clock is behind the latest one. Linux accepts one tick. Far away, it is another connection that
        // uses the same ports, with a clock of its own.
        let behind = match (half.stamp, p.stamp) {
            (Some(last), Some(this)) if clocks && distance.unsigned_abs() <= FAR as u32 => {
                last.wrapping_sub(this) as i32
            }
            _ => 0,
        };
        // As a receiver does it: only what does not come too early sets the clock, and never back. A receiver that did
        // not acknowledge the data yet takes the clock of a repeat too. If this one did not, data that seems old here
        // is stopped in prevent, and has a reading of its own in detect.
        if p.stamp.is_some() && behind <= 0 && (-FAR..=0).contains(&distance) {
            half.stamp = p.stamp;
        }
        if let Some(place) = p.urgent {
            // The firewall clears this mark in prevent.
            half.mark(p.seq.wrapping_add(place));
        }
        if p.payload.is_empty() && p.flags & FIN == 0 {
            return Verdict::Pass;
        }
        let mut verdict = Verdict::Pass;
        let signed = p.signed && !SIGNED_PORTS.iter().any(|&n| n == p.src.port || n == p.dst.port);
        // Most receivers throw this away, so it must not count as read. In detect it still reaches the device, and some
        // do read it, so a second reading contains it.
        let ignored = signed || behind > 1;
        if p.flags & FIN != 0 && !ignored {
            let end = Some(p.seq.wrapping_add(p.payload.len() as u32));
            half.end = end;
            for a in [&mut half.again, &mut half.other].into_iter().flatten() {
                a.end = end;
            }
        }
        let near = distance.unsigned_abs() <= FAR as u32;
        if !prevent && near && !p.payload.is_empty() {
            // With a gap left open, the reading from the gap knows more.
            let known = half.again.as_deref().filter(|a| a.whole).unwrap_or(half);
            if half.other.is_none() && (ignored || known.contradicts(&p)) {
                half.other = Some(Box::new(known.copy()));
            }
            if half.other.is_some() {
                m.latest(&mut half.other, &view, &p);
            }
        }
        if ignored {
            self.counters.conflicts += 1;
            m.alone(&view, p.payload);
            if prevent {
                verdict = Verdict::Drop;
            }
        } else if p.payload.is_empty() {
            if distance == 0 {
                m.finish(half, &view);
            }
        } else if !near {
            m.latest(&mut half.far, &view, &p);
        } else if distance > 0 {
            verdict = ahead(
                half,
                &mut m,
                &view,
                &p,
                expected,
                now,
                prevent,
                &mut self.counters,
            );
            m.alone(&view, p.payload);
        } else {
            let old = distance.unsigned_abs() as usize;
            let (seen, new) = p.payload.split_at(old.min(p.payload.len()));
            let late = prevent && old > half.raw.len() && half.was_refused(&p);
            if late || differs(half, seen, old) || ahead_differs(half, &p) {
                self.counters.conflicts += 1;
                m.alone(&view, p.payload);
                if prevent {
                    // The first version went through, so the second is the one to stop.
                    verdict = Verdict::Drop;
                    half.refuse(&p);
                }
            } else {
                // Too old to compare, or behind a gap that was left open.
                if (half.again.is_some() || old > half.raw.len()) && !m.again(&mut half.again, &view, &p) {
                    self.counters.conflicts += 1;
                    if prevent {
                        verdict = Verdict::Drop;
                        half.refuse(&p);
                    }
                }
                if verdict == Verdict::Pass && !new.is_empty() && m.in_order(half, &view, new, expected) {
                    flow.quiet = true;
                    if !reply {
                        let read = half.base as u32 + half.raw.len() as u32;
                        flow.encrypted = half.next.map(|n| n.wrapping_sub(read));
                    }
                }
                caught_up(half, &mut m, &view);
            }
        }
        let (tested, left) = (m.tested, (m.steps, m.room, m.short));
        let found = Found {
            rules: m.found,
            app: m.app,
            host: m.host,
            target: m.target,
        };
        self.spend(tested, left);
        let block = self.tell(&p, found, proven, now, alerts);
        if let Some(flow) = self.flows.get(&key, now) {
            if block {
                // The receiver closes at once only if this is exactly the number it waits for.
                let at = if distance.unsigned_abs() > FAR as u32 {
                    p.seq
                } else {
                    expected
                };
                flow.cut = Some((reply, at));
                verdict = Verdict::Reset(at);
            }
            if flow.quiet || block {
                flow.halves.iter_mut().for_each(Half::clear);
            }
            let held = flow.halves.iter().map(Half::held).sum();
            self.flows.account(&key, held);
        }
        while self.flows.held > self.settings.max_held && self.flows.remove_oldest() {
            self.counters.evicted += 1;
        }
        verdict
    }

    /// Forgets connections that were quiet for two minutes.
    pub fn tidy(&mut self, now: u64) {
        self.flows.remove_unused(now, 120_000);
    }

    /// Notes what was found. Returns whether the packet has to be stopped.
    fn tell(&mut self, p: &Packet, found: Found, proven: bool, now: u64, alerts: &mut Vec<Alert>) -> bool {
        let spared = |e: &Endpoint| self.settings.spared.iter().any(|n| n.has(&e.ip));
        // Anyone can write the address of someone else as the sender, so that has to be proven.
        let spared = spared(&p.dst) || (proven && spared(&p.src));
        let block =
            self.settings.prevent && !spared && found.rules.iter().any(|&r| self.rules[r as usize].block);
        if block {
            self.counters.blocked += 1;
        }
        for rule in found.rules {
            self.counters.alerts += 1;
            let what = self.hash((rule, p.src.ip, p.dst.ip));
            let last = &mut self.told[what as usize % TOLD];
            if last.0 == what && now.saturating_sub(last.1) < REPEAT_MS {
                continue;
            }
            *last = (what, now);
            alerts.push(Alert {
                rule,
                proto: p.proto,
                src: p.src,
                dst: p.dst,
                proven,
                blocked: block,
                app: found.app,
                host: found.host.clone(),
                target: found.target.clone(),
            });
        }
        block
    }
}

/// Ends a second reading that is not needed any more.
fn caught_up(half: &mut Half, m: &mut Matcher, view: &View) {
    let Some(a) = &mut half.again else { return };
    if a.whole && a.ahead.is_empty() {
        let (Some(end), Some(at)) = (half.next, a.next) else {
            return;
        };
        let missing = end.wrapping_sub(at) as usize;
        if missing > 0 && missing <= FAR as usize {
            // More came behind the gap than could wait. The end of it is still there.
            let there = missing.min(half.raw.len());
            if there < missing {
                a.skip((missing - there) as u32);
            }
            let from = end.wrapping_sub(there as u32);
            m.placed(a, view, &half.raw[half.raw.len() - there..], from);
            a.next = half.next;
        }
        if a.next == half.next {
            // It read everything, in the right order. The other reading missed the gap.
            if let Some(a) = half.again.take() {
                let (stamp, other, far) = (half.stamp, half.other.take(), half.far.take());
                let refused = half.refused;
                *half = *a;
                (half.stamp, half.other, half.far) = (stamp, other, far);
                half.refused = refused;
                half.whole = false;
            }
        } else {
            half.again = None;
        }
    } else if !a.whole && a.base > MAX_AGAIN {
        half.again = None;
    }
}

/// Keeps data that came too early, joined with what it touches. Returns false if there is no room.
fn wait(parts: &mut Vec<(u32, Vec<u8>)>, seq: u32, data: &[u8]) -> bool {
    let held: usize = parts.iter().map(|a| a.1.len()).sum();
    if held + data.len() > MAX_AHEAD {
        return false;
    }
    let touches = |(start, part): &(u32, Vec<u8>)| {
        let shift = seq.wrapping_sub(*start) as i32;
        i64::from(shift) <= part.len() as i64 && i64::from(shift) + data.len() as i64 >= 0
    };
    let mut joined = (seq, data.to_vec());
    let mut found = false;
    while let Some(i) = parts.iter().position(touches) {
        found = true;
        let other = parts.swap_remove(i);
        let (mut first, second) = if other.0.wrapping_sub(joined.0) as i32 <= 0 {
            (other, joined)
        } else {
            (joined, other)
        };
        let known = first
            .1
            .len()
            .saturating_sub(second.0.wrapping_sub(first.0) as usize);
        first.1.extend_from_slice(second.1.get(known..).unwrap_or(&[]));
        joined = first;
    }
    if !found && parts.len() >= MAX_AHEAD_PARTS {
        return false;
    }
    parts.push(joined);
    true
}

/// Data behind a gap: kept until the gap is filled.
#[allow(clippy::too_many_arguments)]
fn ahead(
    half: &mut Half,
    m: &mut Matcher,
    view: &View,
    p: &Packet,
    expected: u32,
    now: u64,
    prevent: bool,
    counters: &mut Counters,
) -> Verdict {
    if half.ahead.is_empty() {
        half.ahead_since = now;
    }
    if ahead_differs(half, p) {
        counters.conflicts += 1;
        return if prevent { Verdict::Drop } else { Verdict::Pass };
    }
    if half.again.is_some() && !m.again(&mut half.again, view, p) {
        counters.conflicts += 1;
        return if prevent { Verdict::Drop } else { Verdict::Pass };
    }
    if now.saturating_sub(half.ahead_since) > GAP_MS {
        // The missing part went by unseen, or it never comes: go on behind it.
        counters.gaps += 1;
        let mut parts = std::mem::take(&mut half.ahead);
        parts.push((p.seq, p.payload.to_vec()));
        parts.sort_by_key(|(seq, _)| seq.wrapping_sub(expected));
        if half.again.is_none() {
            // If the missing part comes all the same, reading begins again at the gap.
            let mut second = half.copy();
            second.ahead = parts.clone();
            second.whole = true;
            half.again = Some(Box::new(second));
        }
        let mut next = expected;
        for (seq, part) in parts {
            let shift = next.wrapping_sub(seq) as i32;
            if shift < 0 {
                half.skip(shift.unsigned_abs());
                m.placed(half, view, &part, seq);
            } else if let Some(more) = part.get(shift as usize..) {
                m.placed(half, view, more, next);
            } else {
                continue;
            }
            next = seq.wrapping_add(part.len() as u32);
        }
        half.next = Some(next);
        return Verdict::Pass;
    }
    if !wait(&mut half.ahead, p.seq, p.payload) && prevent {
        // The sender repeats it later, as after any loss on the way.
        return Verdict::Drop;
    }
    Verdict::Pass
}

/// Whether a part that came early says something else for the same place.
fn ahead_differs(half: &Half, p: &Packet) -> bool {
    half.ahead.iter().any(|(seq, part)| {
        let shift = p.seq.wrapping_sub(*seq) as i32;
        let (a, b) = if shift >= 0 {
            (part.get(shift as usize..), Some(p.payload))
        } else {
            (
                Some(part.as_slice()),
                p.payload.get(shift.unsigned_abs() as usize..),
            )
        };
        matches!((a, b), (Some(a), Some(b)) if a.iter().zip(b).any(|(x, y)| x != y))
    })
}

/// Compares repeated data with what was read. `old`: how far before the expected place it begins.
fn differs(half: &Half, seen: &[u8], old: usize) -> bool {
    // A probe that asks if the other side is still there repeats one byte, and its value is often made up.
    if seen.len() <= 1 {
        return false;
    }
    let raw = &half.raw;
    let (skip, from) = if old > raw.len() {
        (old - raw.len(), 0)
    } else {
        (0, raw.len() - old)
    };
    seen.get(skip..)
        .is_some_and(|s| s.iter().zip(&raw[from..]).any(|(a, b)| a != b))
}

fn text(out: &mut String, bytes: &[u8]) {
    out.push('"');
    for &b in bytes {
        match b {
            b'"' | b'\\' => {
                out.push('\\');
                out.push(b as char);
            }
            0x20..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("\\u{b:04x}")),
        }
    }
    out.push('"');
}

fn address(ip: &[u8; 16]) -> String {
    if packet::is_v4(ip) {
        std::net::Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]).to_string()
    } else {
        std::net::Ipv6Addr::from(*ip).to_string()
    }
}

/// The alert as one line in the format that Suricata writes. `time`: seconds since 1970.
pub fn as_json(alert: &Alert, rule: &Rule, time: f64) -> String {
    let mut out = format!(
        "{{\"timestamp\":{time:.3},\"event_type\":\"alert\",\"sensor\":\"karamazov-ips\",\"src_ip\":\"{}\",\"src_port\":{},\
         \"dest_ip\":\"{}\",\"dest_port\":{},\"proto\":\"{}\",",
        address(&alert.src.ip),
        alert.src.port,
        address(&alert.dst.ip),
        alert.dst.port,
        if alert.proto == Proto::Tcp { "TCP" } else { "UDP" },
    );
    let app = match alert.app {
        App::Any => "",
        App::Http => "http",
        App::Tls => "tls",
        App::Dns => "dns",
    };
    if !app.is_empty() {
        out.push_str(&format!("\"app_proto\":\"{app}\","));
    }
    if alert.app == App::Http {
        out.push_str("\"http\":{\"hostname\":");
        text(&mut out, &alert.host);
        out.push_str(",\"url\":");
        text(&mut out, &alert.target);
        out.push_str("},");
    } else if alert.app == App::Tls {
        out.push_str("\"tls\":{\"sni\":");
        text(&mut out, &alert.host);
        out.push_str("},");
    }
    out.push_str(&format!(
        "\"alert\":{{\"action\":\"{}\",\"proven\":{},\"gid\":1,\"signature_id\":{},\"rev\":{},\"signature\":",
        if alert.blocked { "blocked" } else { "allowed" },
        alert.proven,
        rule.sid,
        rule.rev
    ));
    text(&mut out, rule.message.as_bytes());
    out.push_str(",\"category\":");
    text(&mut out, rule.class.as_bytes());
    out.push_str(&format!(",\"severity\":{}}}}}\n", rule.severity));
    out
}
