//! Server names in the first bytes of a TCP connection, also when a TLS ClientHello or an HTTP request comes in
//! several packets or TLS records. `read_name()` in `daemon/karamazov-dpid/packet_parse.c` follows the same rules and
//! `packet_parse.h` describes them; `tests/fuzz/fuzz_names.c` compares the two.

pub const NAME_SLOTS: usize = 64;
pub const NAME_BYTES: usize = 4096;

/// One direction of a connection, cleared for a new one. `name_flow_t` in C.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NameFlow {
    pub start: u32,
    pub len: u16,
    pub mark: u16,
    pub ticket: u16,
    pub slot: u8,
    pub state: u8,
}

/// `name_slot_t` in C.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct NameSlot {
    start: u32,
    used: u32,
    ticket: u16,
    len: u16,
    done: u8,
    waits: u8,
    gap: u8,
    spare: u8,
    seen: [u8; NAME_BYTES / 8],
    data: [u8; NAME_BYTES],
}

/// `name_reader_t` in C.
#[repr(C)]
pub struct NameReader {
    clock: u32,
    slot: [NameSlot; NAME_SLOTS],
}

impl NameReader {
    pub const fn new() -> Self {
        const EMPTY: NameSlot = NameSlot {
            start: 0,
            used: 0,
            ticket: 0,
            len: 0,
            done: 0,
            waits: 0,
            gap: 0,
            spare: 0,
            seen: [0; NAME_BYTES / 8],
            data: [0; NAME_BYTES],
        };
        Self {
            clock: 0,
            slot: [EMPTY; NAME_SLOTS],
        }
    }
}

impl Default for NameReader {
    fn default() -> Self {
        Self::new()
    }
}

/// A name of at most 255 bytes, none of them zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Name {
    bytes: [u8; 255],
    len: u8,
}

impl Name {
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or(&[])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // passed on once, and there is no allocator
pub enum Reading {
    Nothing,
    Found(Name),
    Unreadable,
    Going,
}

const NEW: u8 = 0;
/// After a FIN or RST.
const ENDED: u8 = 1;
const FIRST: u8 = 2;
/// A second beginning, which may be made up.
const ODD: u8 = 3;
const PLAIN: u8 = 4;
const NAMED: u8 = 5;
/// After a FIN or RST that followed what may have been the first letters of a message.
const CUT: u8 = 6;
const READING: u8 = 7;
const SURE: u8 = 8;

/// In `NameFlow::slot`, the higher the stricter: a message of several segments has been read, and another one
/// after it, and there was a second beginning, after which only a whole message in one segment says something.
const ONE_READ: u8 = 0x40;
const MORE_READ: u8 = 0x80;
const TWO_STARTS: u8 = 0xC0;

const WAITS: u8 = 16;
const NEXT_START: u32 = 1 << 20;
const NEAR: core::ops::Range<i32> = -(NAME_BYTES as i32)..NAME_BYTES as i32;
const FIN_OR_RST: u8 = 0x05;
const SYN: u8 = 0x02;
const URG: u8 = 0x20;
const METHOD_MAX: usize = 32;

#[allow(clippy::large_enum_variant)]
pub(crate) enum Scan {
    /// No message that has a name.
    No,
    /// May still become one.
    More,
    /// Is one, but not complete.
    Sure,
    Nameless,
    Name(Name),
    /// Is one with wrong lengths.
    Bad,
}

impl Scan {
    fn reading(&self) -> u8 {
        if matches!(self, Self::Sure) {
            SURE
        } else {
            READING
        }
    }

    pub(crate) fn unfinished(&self) -> bool {
        matches!(self, Self::More | Self::Sure)
    }
}

fn be16(p: &[u8], at: usize) -> Option<usize> {
    match p.get(at..)? {
        [a, b, ..] => Some(usize::from(*a) << 8 | usize::from(*b)),
        _ => None,
    }
}

fn take_name(p: &[u8]) -> Scan {
    let mut name = Name {
        bytes: [0; 255],
        len: 0,
    };
    match (u8::try_from(p.len()), name.bytes.get_mut(..p.len())) {
        (Ok(len), Some(to)) if len > 0 && p.iter().all(|b| *b != 0) => {
            to.copy_from_slice(p);
            name.len = len;
            Scan::Name(name)
        }
        _ => Scan::Bad,
    }
}

/// `p`: what is there of a ClientHello of `total` bytes. `More` if the name may still come.
pub(crate) fn hello_name(p: &[u8], total: usize) -> Scan {
    let mut pos = 38; // type, length, version, random
    if total < pos {
        return Scan::Bad;
    }
    // Session, ciphers, compression: a length and that many bytes.
    for wide in [1, 2, 1] {
        if wide > total - pos {
            return Scan::Bad;
        }
        let size = if wide == 2 {
            be16(p, pos)
        } else {
            p.get(pos).map(|b| usize::from(*b))
        };
        let Some(size) = size else { return Scan::More };
        pos += wide;
        if size > total - pos {
            return Scan::Bad;
        }
        pos += size;
    }
    if pos == total {
        return Scan::Nameless;
    }
    if total - pos < 2 {
        return Scan::Bad;
    }
    let Some(size) = be16(p, pos) else {
        return Scan::More;
    };
    pos += 2;
    if size > total - pos {
        return Scan::Bad;
    }
    let end = pos + size;
    while pos < end {
        if end - pos < 4 {
            return Scan::Bad;
        }
        let (Some(kind), Some(size)) = (be16(p, pos), be16(p, pos + 2)) else {
            return Scan::More;
        };
        pos += 4;
        if size > end - pos {
            return Scan::Bad;
        }
        if kind == 0 {
            if size < 5 {
                return Scan::Bad;
            }
            // List length, kind of name, length, name.
            let Some(field) = p.get(pos..pos + size) else {
                return Scan::More;
            };
            return match (field, be16(field, 3)) {
                ([_, _, 0, _, _, names @ ..], Some(n)) => names.get(..n).map_or(Scan::Bad, take_name),
                _ => Scan::Bad,
            };
        }
        pos += size;
    }
    Scan::Nameless
}

fn scan_tls(p: &[u8]) -> Scan {
    let mut hello = [0u8; NAME_BYTES];
    let (mut at, mut have, mut broken, mut open) = (0, 0, false, false);
    let mut passed = false; // over a record of another kind, just now
    while at < p.len() && have < NAME_BYTES {
        if have >= 4
            && have >= 4 + (usize::from(hello[1]) << 16 | usize::from(hello[2]) << 8 | usize::from(hello[3]))
        {
            break;
        }
        let rest = p.get(at..).unwrap_or(&[]);
        match between(rest) {
            Some(0) => {}
            Some(size) => {
                at += size;
                passed = true;
                continue;
            }
            None => {
                open = true;
                break;
            }
        }
        // OpenSSL wants version 3.x here, servers in Go only one below 0x1000.
        if !matches!(rest, [0x16] | [0x16, 0..=0x0f, ..]) {
            broken = true;
            break;
        }
        let ([_, _, _, _, _, body @ ..], Some(size)) = (rest, be16(rest, 3)) else {
            break;
        };
        if size > 16640 {
            broken = true;
            break;
        }
        let part = size.min(body.len()).min(NAME_BYTES - have);
        if let (Some(to), Some(from)) = (hello.get_mut(have..have + part), body.get(..part)) {
            to.copy_from_slice(from);
        }
        have += part;
        passed = false;
        if part < size {
            open = true;
            break;
        }
        at += 5 + part;
    }
    let early = if broken { Scan::No } else { Scan::More };
    if have == 0 {
        return if passed && at == p.len() { Scan::No } else { early };
    }
    if hello[0] != 1 || (have > 1 && hello[1] > 3) {
        return Scan::No;
    }
    if have <= 5 {
        return early;
    }
    let total = 4 + (usize::from(hello[1]) << 16 | usize::from(hello[2]) << 8 | usize::from(hello[3]));
    match hello_name(hello.get(..have.min(total)).unwrap_or(&[]), total) {
        Scan::More if broken => Scan::Bad,
        Scan::More => Scan::Sure,
        // A client that knows what the server will ask for can send its second ClientHello with the first one.
        _ if have >= total && (open || have > total || follows(p.get(at..).unwrap_or(&[]))) => Scan::Bad,
        found => found,
    }
}

/// The size of a record that a server passes over in front of a second ClientHello and between its parts: a change of
/// ciphers or a warning. 0: another record. `None`: it is not complete.
fn between(p: &[u8]) -> Option<usize> {
    let whole: &[u8] = match p {
        [0x14, ..] => &[0x14, 3, 0, 0, 1, 1],
        [0x15, ..] => &[0x15, 3, 0, 0, 2, 1, 0],
        _ => return Some(0),
    };
    let same = |(i, (a, b)): (usize, (&u8, &u8))| a == b || i == 2 || i == 6 || (i == 1 && *a < 0x10);
    if !p.iter().zip(whole).enumerate().all(same) {
        return Some(0);
    }
    (p.len() >= whole.len()).then_some(whole.len())
}

/// Whether another handshake message comes next.
fn follows(mut p: &[u8]) -> bool {
    loop {
        match between(p) {
            Some(0) => return p.first() == Some(&0x16),
            Some(size) => p = p.get(size..).unwrap_or(&[]),
            None => return true,
        }
    }
}

fn after_letters<'a>(p: &'a [u8], lower: &[u8]) -> Option<&'a [u8]> {
    p.get(..lower.len())?
        .eq_ignore_ascii_case(lower)
        .then(|| p.get(lower.len()..))?
}

fn blank(b: &u8) -> bool {
    matches!(b, b' ' | b'\t')
}

/// After the method of a request.
enum Target<'a> {
    No,
    More,
    /// A path.
    Path,
    /// What follows "http://" or CONNECT, and counts instead of the Host header (RFC 9112, section 3.2.2).
    Address(&'a [u8]),
    /// The same with another scheme. Servers differ in which of the two they go by.
    Other(&'a [u8]),
}

fn request_target<'a>(method: &[u8], rest: &'a [u8]) -> Target<'a> {
    let Some(from) = rest.iter().position(|b| *b != b' ') else {
        return Target::More;
    };
    let target = rest.get(from..).unwrap_or(&[]);
    if method == b"CONNECT" {
        return Target::Address(target);
    }
    match target.first() {
        Some(b'/' | b'*') => return Target::Path,
        Some(b) if b.is_ascii_alphabetic() => {}
        _ => return Target::No,
    }
    let scheme = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.');
    let Some(size) = target.iter().position(|b| !scheme(b)) else {
        return Target::More;
    };
    let after = target.get(size..).unwrap_or(&[]);
    if let Some(address) = after.strip_prefix(b"://") {
        if target
            .get(..size)
            .is_some_and(|s| s.eq_ignore_ascii_case(b"http"))
        {
            Target::Address(address)
        } else {
            Target::Other(address)
        }
    } else if b"://".starts_with(after) {
        Target::More
    } else {
        Target::No
    }
}

fn address_name(address: &[u8]) -> Scan {
    let end = address
        .iter()
        .position(|b| *b <= b' ' || matches!(b, b'/' | b'?' | b'#'));
    let host = address.get(..end.unwrap_or(address.len())).unwrap_or(&[]);
    let user = host.iter().rposition(|b| *b == b'@').map_or(0, |at| at + 1);
    take_name(host.get(user..).unwrap_or(&[]))
}

/// Servers skip empty lines before a request and take methods that they do not know, so both count as a request here.
fn scan_http(p: &[u8]) -> Scan {
    let Some(from) = p.iter().position(|b| !matches!(b, b'\r' | b'\n')) else {
        return Scan::More;
    };
    let mut rest = p.get(from..).unwrap_or(&[]);
    // RFC 9110, section 5.6.2: token
    // No `contains` here: on 32-bit processors it calls a function of Rust's library, which the packages do not carry.
    let letters = |b: &u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".iter().any(|c| c == b);
    let size = rest.iter().position(|b| !letters(b)).unwrap_or(rest.len());
    if size > METHOD_MAX {
        return Scan::No;
    }
    let (method, after) = (rest.get(..size).unwrap_or(&[]), rest.get(size..).unwrap_or(&[]));
    match after.first() {
        None => return Scan::More,
        Some(b' ') if size > 0 => {}
        _ => return Scan::No,
    }
    let target = request_target(method, after);
    match target {
        Target::No => return Scan::No,
        Target::More => return Scan::More,
        _ => {}
    }
    let (mut first, mut named) = (true, None);
    while let Some(size) = rest.iter().position(|b| *b == b'\n') {
        let line = rest.get(..size).unwrap_or(&[]);
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        rest = rest.get(size + 1..).unwrap_or(&[]);
        if first {
            first = false;
            if !line.windows(6).any(|w| w == b" HTTP/") {
                return Scan::No;
            }
            match target {
                Target::Address(address) => return address_name(address),
                Target::Other(address) => match address_name(address) {
                    Scan::Name(name) => named = Some(name),
                    found => return found,
                },
                _ => {}
            }
        } else if line.is_empty() {
            return named.map_or(Scan::Nameless, Scan::Name);
        } else if let Some(value) = after_letters(line, b"host:") {
            let Some(from) = value.iter().position(|b| !blank(b)) else {
                // Some servers go on in the next line if it begins with a blank.
                return match rest.first() {
                    None => Scan::Sure,
                    Some(b) if named.is_some() || blank(b) => Scan::Bad,
                    _ => Scan::Nameless,
                };
            };
            let to = value.iter().rposition(|b| !blank(b)).map_or(0, |at| at + 1);
            let value = value.get(from..to).unwrap_or(&[]);
            return match named {
                Some(name) if name.as_bytes().eq_ignore_ascii_case(value) => Scan::Name(name),
                Some(_) => Scan::Bad,
                None => take_name(value),
            };
        }
    }
    Scan::Sure
}

fn scan(p: &[u8]) -> Scan {
    if matches!(p.first(), Some(0x14..=0x16)) {
        scan_tls(p)
    } else {
        scan_http(p)
    }
}

impl NameSlot {
    fn bytes(&self) -> &[u8] {
        self.data.get(..usize::from(self.len)).unwrap_or(&[])
    }

    /// 1: something came before what precedes it. 2: and looked like a beginning.
    fn note_gap(&mut self, at: usize, p: &[u8]) {
        if at > usize::from(self.len) && self.gap < 2 {
            self.gap = if matches!(scan(p), Scan::No) { 1 } else { 2 };
        }
    }

    /// Whether there are bytes after a gap.
    fn more_after(&self) -> bool {
        let len = usize::from(self.len);
        let mut rest = self.seen.get(len >> 3..).unwrap_or(&[]).iter();
        rest.next().is_some_and(|b| b >> (len & 7) != 0) || rest.any(|b| *b != 0)
    }

    fn full(&self) -> bool {
        usize::from(self.len) == NAME_BYTES
    }

    /// False if a byte that is known comes with another value.
    fn put(&mut self, at: usize, p: &[u8]) -> bool {
        for (k, new) in (at..NAME_BYTES).zip(p) {
            let (Some(seen), Some(old)) = (self.seen.get_mut(k >> 3), self.data.get_mut(k)) else {
                break;
            };
            let bit = 1 << (k & 7);
            if *seen & bit != 0 && old != new {
                return false;
            }
            *seen |= bit;
            *old = *new;
        }
        while self
            .seen
            .get(usize::from(self.len >> 3))
            .is_some_and(|b| b & (1 << (self.len & 7)) != 0)
        {
            self.len += 1;
        }
        true
    }
}

impl NameFlow {
    fn go_to(&mut self, state: u8, start: u32, len: usize) {
        self.state = state;
        self.start = start;
        self.len = len as u16; // a segment is shorter than 65536 bytes
    }

    /// Whether a SYN after the end begins a real connection on the same ports. Systems count its number up from the last
    /// one (RFC 6528, RFC 9293), and what still comes for the last one is then told apart by its distance.
    fn used_again(&self, seq: u32) -> bool {
        self.state == ENDED && (NEXT_START..1 << 31).contains(&seq.wrapping_sub(self.start))
    }

    fn give_up(&mut self, seq: u32, len: usize) -> Reading {
        self.go_to(PLAIN, seq, len);
        Reading::Unreadable
    }

    /// Whether a segment may lie in the message that was read last, whose place has been given to another connection.
    fn was_pushed_out(&self, kept: bool, seq: u32) -> bool {
        let steps = self.mark.wrapping_sub((seq >> 8) as u16);
        self.slot >= ONE_READ && !kept && usize::from(steps) <= NAME_BYTES >> 8
    }

    /// A segment that changes nothing, because it is far from where the connection is.
    fn apart(&self, seq: u32, p: &[u8], flags: u8, reading: bool) -> Reading {
        match apart(p, flags) {
            Reading::Nothing if !p.is_empty() && self.may_contradict(false, seq) => Reading::Unreadable,
            Reading::Nothing if reading => Reading::Going,
            found => found,
        }
    }

    /// A segment from behind that is no message: whether it may belong to one that was read, with other bytes.
    fn may_contradict(&self, kept: bool, seq: u32) -> bool {
        self.slot >= MORE_READ || self.was_pushed_out(kept, seq)
    }
}

impl NameReader {
    fn owned(&mut self, f: &NameFlow) -> Option<&mut NameSlot> {
        let s = self.slot.get_mut(usize::from(f.slot) % NAME_SLOTS)?;
        (f.ticket != 0 && s.used != 0 && s.ticket == f.ticket).then_some(s)
    }

    fn free(&mut self, f: &NameFlow) {
        if let Some(s) = self.owned(f) {
            s.used = 0;
        }
    }

    /// A new message, with its first bytes.
    fn open(&mut self, f: &mut NameFlow, at: usize, p: &[u8]) -> Reading {
        self.free(f);
        self.clock = self.clock.checked_add(1).unwrap_or(1);
        let clock = self.clock;
        // Free ones first, then finished ones, then the oldest.
        let order = |s: &NameSlot| match s.used {
            0 => (0, 0),
            used => (2 - s.done.min(1), used),
        };
        if let Some((i, s)) = self.slot.iter_mut().enumerate().min_by_key(|(_, s)| order(s)) {
            s.seen = [0; NAME_BYTES / 8];
            s.used = clock;
            s.ticket = s.ticket.checked_add(1).unwrap_or(1);
            s.start = f.start;
            s.len = 0;
            s.done = 0;
            s.waits = 0;
            s.gap = 0;
            f.slot = i as u8 | if f.slot >= ONE_READ { MORE_READ } else { 0 };
            f.ticket = s.ticket;
            f.len = u16::MAX; // while it is read: where it must end
            s.note_gap(at, p);
            s.put(at, p);
        }
        Reading::Going
    }

    /// `tcp`: a TCP segment from its header on, without what follows the IP packet.
    pub fn read(&mut self, f: &mut NameFlow, tcp: &[u8]) -> Reading {
        let &[_, _, _, _, s0, s1, s2, s3, _, _, _, _, size, flags, _, _, _, _, _, _, ..] = tcp else {
            return Reading::Nothing;
        };
        let head = usize::from(size >> 4) * 4;
        if head < 20 || tcp.len() > 65535 {
            return Reading::Nothing;
        }
        let Some(p) = tcp.get(head..) else {
            return Reading::Nothing;
        };
        let seq = u32::from_be_bytes([s0, s1, s2, s3]);
        let mut result = self.segment(f, seq, flags, p);
        if flags & FIN_OR_RST != 0 && f.state >= FIRST && f.state != CUT {
            if f.state == FIRST && !NEAR.contains(&(seq.wrapping_sub(f.start) as i32)) {
                return result;
            }
            if let Some(s) = self.owned(f).filter(|_| f.state >= READING) {
                // Servers end a connection only at the byte that they wait for (RFC 5961). Elsewhere it may go on.
                let at = seq
                    .wrapping_add(u32::from(flags & SYN != 0))
                    .wrapping_add(p.len() as u32)
                    .wrapping_sub(f.start);
                if at != u32::from(s.len) {
                    let lost = at < NEXT_START && (f.state == SURE || s.gap != 0);
                    return if lost { Reading::Unreadable } else { result };
                }
            }
            // The ports may be used again.
            if f.state == READING && self.owned(f).is_some_and(|s| s.gap == 0) {
                f.state = CUT;
                return result;
            }
            if f.state >= READING {
                self.free(f);
                result = f.give_up(f.start, 0);
            }
            f.state = if matches!(f.state, FIRST | ODD) {
                ODD
            } else {
                ENDED
            };
        }
        result
    }

    fn segment(&mut self, f: &mut NameFlow, mut seq: u32, flags: u8, mut p: &[u8]) -> Reading {
        let reading = f.state >= READING;
        let cut = f.state == CUT;
        if flags & SYN != 0 {
            seq = seq.wrapping_add(1);
        }
        // Far from the message that is being read, or from where one is expected, a server ignores a segment
        // (RFC 5961, RFC 9293). It says nothing about the message, but may belong to another connection.
        let far = !NEAR.contains(&(seq.wrapping_sub(f.start) as i32));
        if far
            && (flags & SYN != 0 || p.is_empty())
            && (f.state == FIRST || self.owned(f).is_some_and(|_| reading))
        {
            return f.apart(seq, p, flags, reading);
        }
        if far && !p.is_empty() && seq.wrapping_sub(f.start) < 1 << 31 {
            if let Some(s) = self.owned(f).filter(|_| reading) {
                s.waits = s.waits.saturating_add(1);
                if s.waits < WAITS {
                    if seq.wrapping_sub(f.start) < NEXT_START {
                        s.gap = s.gap.max(1); // the server may have more of the message than was seen here
                    }
                    return f.apart(seq, p, flags, true);
                }
            }
        }
        let behind = f.start.wrapping_sub(seq);
        if far && !p.is_empty() && !(behind <= 1 << 31 && p.len() > behind as usize) {
            if f.state == FIRST && f.len < u16::from(WAITS) {
                f.len += 1; // there is no message yet, so this counts how many were passed over
                return f.apart(seq, p, flags, false);
            }
            if flags & URG != 0 && behind <= 1 << 31 && reading && self.owned(f).is_some() {
                return f.apart(seq, p, flags, true);
            }
        }
        if flags & SYN != 0 && (matches!(f.state, NEW | ENDED) || f.start != seq) {
            // Another connection, or a packet that only we are meant to believe.
            // So what was read is not forgotten.
            let next = f.state == NEW || f.used_again(seq);
            f.go_to(if next { FIRST } else { ODD }, seq, 0);
            if reading || cut {
                self.free(f);
                return Reading::Unreadable;
            }
        }
        let nothing = || p.is_empty() || matches!(scan(p), Scan::No);
        // What still comes for a connection that has ended, until the ports are used again.
        let rest = f.state == ENDED
            && flags & SYN == 0
            && seq.wrapping_sub(f.start).wrapping_add(NAME_BYTES as u32) < NEXT_START;
        if flags & (URG | SYN) == URG && !rest && !(f.state == PLAIN && nothing()) {
            self.free(f);
            return f.give_up(seq, p.len()); // the server may take a byte out of what follows
        }
        if p.is_empty() {
            return Reading::Nothing;
        }
        if cut {
            self.free(f);
            return f.give_up(seq, p.len());
        }
        if f.state == NEW {
            f.go_to(FIRST, seq, 0);
        }
        let mut off = seq.wrapping_sub(f.start) as i32;
        if (f.state == ENDED && !rest && off >= i32::from(f.len))
            || (f.state == FIRST && !NEAR.contains(&off))
        {
            f.state = ODD;
        }
        let kept = self.owned(f).is_some();
        let pushed_out = f.was_pushed_out(kept, seq);
        if f.state == ODD {
            if (ONE_READ..TWO_STARTS).contains(&f.slot) && self.owned(f).is_none() {
                // What was read before can no longer be compared.
                return match scan(p) {
                    Scan::Name(name) => Reading::Found(name),
                    _ => {
                        f.slot |= TWO_STARTS;
                        f.give_up(seq, p.len())
                    }
                };
            }
            f.slot |= TWO_STARTS;
            f.start = seq;
            off = 0;
        }

        if let Some(s) = self.owned(f).filter(|_| !reading) {
            // The message that was read last.
            let at = seq.wrapping_sub(s.start) as i32;
            let (skip, from) = if at < 0 {
                (at.unsigned_abs(), 0)
            } else {
                (0, at as u32)
            };
            let new = p.get(skip as usize..).unwrap_or(&[]);
            let old = s.bytes().get(from as usize..).unwrap_or(&[]);
            if new.iter().zip(old).any(|(a, b)| a != b) {
                return Reading::Unreadable;
            }
            if at >= 0 && !old.is_empty() {
                match new.get(old.len()..) {
                    Some(rest) if !rest.is_empty() => p = rest,
                    _ => return Reading::Nothing,
                }
                seq = seq.wrapping_add(old.len() as u32);
                off = off.wrapping_add(old.len() as i32);
            }
        }
        if off < 0 {
            // Late, or the real beginning after something made up: the rest may have passed already.
            match scan(p) {
                Scan::Name(name) => return Reading::Found(name),
                Scan::More | Scan::Sure | Scan::Bad => return Reading::Unreadable,
                // Before the SYN there is nothing but a keepalive.
                Scan::No | Scan::Nameless if f.state == FIRST && p != [0] => return Reading::Unreadable,
                Scan::No | Scan::Nameless if f.may_contradict(kept, seq) => return Reading::Unreadable,
                Scan::No | Scan::Nameless => {}
            }
            match p.get(off.unsigned_abs() as usize..) {
                Some(rest) if !rest.is_empty() => p = rest,
                _ => return Reading::Nothing,
            }
            seq = f.start;
            off = 0;
        }
        let at = off as usize; // not below zero from here on
        if rest {
            return match apart(p, flags) {
                Reading::Nothing if f.slot >= MORE_READ || (f.slot >= ONE_READ && !kept) => {
                    Reading::Unreadable
                }
                found => found,
            };
        }
        let mut mixed = false; // bytes that came out of order would be forgotten with a new message
        if reading {
            let Some(s) = self.owned(f) else {
                return f.give_up(seq, p.len());
            };
            let before = s.len;
            let result = next_part(f, s, seq, at, p);
            if !matches!(result, Reading::Nothing) || f.state != PLAIN || at != usize::from(before) {
                return result;
            }
            mixed = self.owned(f).is_some_and(|s| s.gap != 0);
            f.len = before; // what came before this segment was no message, but this may begin one
        }

        let first = f.state == FIRST || f.state == ODD;
        let forward = !first && at >= usize::from(f.len);
        // A message after a gap at the very beginning may be made up.
        let mut found = if first && at > 0 { Scan::No } else { scan(p) };
        if matches!(f.state, PLAIN | ENDED) && !forward && found.unfinished() {
            found = Scan::Bad; // was something else before
        }
        if found.unfinished() && (mixed || (at == 0 && !first && !forward && f.may_contradict(kept, seq))) {
            found = Scan::Bad;
        }
        if pushed_out && (f.state == ODD || f.slot >= TWO_STARTS) && matches!(found, Scan::No) {
            return f.give_up(seq, p.len());
        }
        if at > 0 && !forward && matches!(found, Scan::No | Scan::More) {
            // Not from the beginning.
            if !pushed_out && !matches!(f.state, PLAIN | ENDED) && at < NAME_BYTES {
                f.state = READING;
                return self.open(f, at, p);
            }
            return if f.may_contradict(kept, seq) {
                Reading::Unreadable
            } else {
                Reading::Nothing
            };
        }
        match found {
            Scan::No if !first && !forward && f.may_contradict(kept, seq) => Reading::Unreadable,
            Scan::Bad => f.give_up(seq, p.len()),
            Scan::More | Scan::Sure if p.len() >= NAME_BYTES || f.slot >= TWO_STARTS => {
                f.give_up(seq, p.len())
            }
            Scan::More | Scan::Sure => {
                let old = usize::from(f.len).saturating_sub(at);
                f.go_to(found.reading(), seq, p.len());
                self.open(f, 0, p);
                if let Some(s) = self.owned(f).filter(|_| !first && !forward) {
                    s.gap = s.gap.max(1); // more of it may have passed already, so its end is no harmless one
                    f.len = old as u16; // the server has these bytes: this may repeat them, but not hide what follows
                }
                Reading::Going
            }
            Scan::No => {
                f.go_to(PLAIN, seq, p.len());
                if let Some((start, len)) = self.owned(f).filter(|_| mixed).map(|s| (s.start, s.len)) {
                    f.go_to(PLAIN, start, usize::from(len)); // all of it has been read
                }
                Reading::Nothing
            }
            Scan::Nameless => {
                f.go_to(NAMED, seq, p.len());
                Reading::Nothing
            }
            Scan::Name(name) => {
                f.go_to(NAMED, seq, p.len());
                Reading::Found(name)
            }
        }
    }
}

/// What a segment says by itself.
fn apart(p: &[u8], flags: u8) -> Reading {
    match if p.is_empty() { Scan::No } else { scan(p) } {
        Scan::Name(name) if flags & URG == 0 => Reading::Found(name),
        Scan::Name(_) | Scan::More | Scan::Sure | Scan::Bad => Reading::Unreadable,
        _ => Reading::Nothing,
    }
}

/// A segment for a message that is being read.
fn next_part(f: &mut NameFlow, s: &mut NameSlot, seq: u32, at: usize, p: &[u8]) -> Reading {
    let before = s.len;
    s.note_gap(at, p);
    let mut give_up = at >= NAME_BYTES || !s.put(at, p);
    if !give_up && s.len == before {
        s.waits = s.waits.saturating_add(1);
        if s.waits < WAITS {
            return Reading::Going;
        }
        give_up = true;
    }
    let found = if give_up { Scan::Bad } else { scan(s.bytes()) };
    // If the beginning came late and is of no use, it may be made up.
    let odd = matches!(found, Scan::No) && s.gap == 2;
    if matches!(found, Scan::Bad) || odd || (s.full() && found.unfinished()) {
        s.used = 0;
        return f.give_up(seq, p.len());
    }
    if found.unfinished() {
        f.state = found.reading();
        return Reading::Going;
    }
    if (s.gap != 0 && s.more_after()) || s.len > f.len {
        s.used = 0;
        return f.give_up(seq, p.len());
    }
    s.done = 1; // kept, to see whether a byte comes again with another value
    if f.slot < ONE_READ {
        f.slot |= ONE_READ;
    }
    f.mark = (f.start.wrapping_add(u32::from(s.len)) >> 8) as u16;
    let state = if matches!(found, Scan::No) { PLAIN } else { NAMED };
    f.go_to(state, f.start, usize::from(s.len));
    match found {
        Scan::Name(name) => Reading::Found(name),
        _ => Reading::Nothing,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::{boxed::Box, vec, vec::Vec};

    const NAME: &[u8] = b"blocked.example";

    fn hello(name: &[u8]) -> Vec<u8> {
        let n = name.len();
        let two = |v: usize| (v as u16).to_be_bytes();
        let mut body = [&[3, 3][..], &[7; 32], &[0], &[0, 2, 0x13, 1], &[1, 0]].concat();
        body.extend(
            [
                &two(n + 9)[..],
                &[0, 0],
                &two(n + 5),
                &two(n + 3),
                &[0],
                &two(n),
                name,
            ]
            .concat(),
        );
        [&[1, 0][..], &two(body.len()), &body].concat()
    }

    fn record(p: &[u8]) -> Vec<u8> {
        [&[0x16, 3, 1][..], &(p.len() as u16).to_be_bytes(), p].concat()
    }

    #[test]
    fn a_record_of_any_version_that_a_server_in_go_takes() {
        for version in 0..=0xff {
            let mut message = record(&hello(NAME));
            message[1] = version;
            let line = Line::parts(&message, &[(0, message.len())]);
            assert_eq!(line.names.len(), usize::from(version < 0x10), "{version}");
        }
    }

    fn request(name: &[u8]) -> Vec<u8> {
        [b"GET /a HTTP/1.1\r\nAccept: */*\r\nhOst: ", name, b"\r\n\r\n"].concat()
    }

    struct Line {
        reader: Box<NameReader>,
        flow: NameFlow,
        names: Vec<Vec<u8>>,
        unreadable: usize,
    }

    impl Line {
        fn new() -> Self {
            let mut line = Self {
                reader: Box::default(),
                flow: NameFlow::default(),
                names: Vec::new(),
                unreadable: 0,
            };
            line.send(u32::MAX - 20, SYN, &[]);
            line
        }

        fn send(&mut self, seq: u32, flags: u8, p: &[u8]) {
            let mut tcp = std::vec![0; 20];
            tcp[4..8].copy_from_slice(&seq.to_be_bytes());
            tcp[12] = 0x50;
            tcp[13] = flags;
            tcp.extend(p);
            match self.reader.read(&mut self.flow, &tcp) {
                Reading::Found(name) => self.names.push(name.as_bytes().to_vec()),
                Reading::Unreadable => self.unreadable += 1,
                _ => {}
            }
        }

        /// Parts of a message, by their place in it.
        fn parts(message: &[u8], parts: &[(usize, usize)]) -> Self {
            let mut line = Self::new();
            for (from, to) in parts {
                line.at(*from, &message[*from..*to]);
            }
            line
        }

        fn at(&mut self, place: usize, p: &[u8]) {
            self.send((u32::MAX - 19).wrapping_add(place as u32), 0x18, p);
        }

        fn result(&self) -> (Vec<&[u8]>, usize) {
            (self.names.iter().map(|n| &n[..]).collect(), self.unreadable)
        }
    }

    #[test]
    fn a_name_is_found_wherever_the_message_is_cut() {
        let two_records = |cut| [record(&hello(NAME)[..cut]), record(&hello(NAME)[cut..])].concat();
        for message in [
            record(&hello(NAME)),
            request(NAME),
            two_records(1),
            two_records(60),
            two_records(70),
        ] {
            let n = message.len();
            assert_eq!(Line::parts(&message, &[(0, n)]).result(), (std::vec![NAME], 0));
            for cut in 1..n {
                assert_eq!(
                    Line::parts(&message, &[(0, cut), (cut, n)]).result(),
                    (std::vec![NAME], 0),
                    "{cut}"
                );
                let turned = Line::parts(&message, &[(cut, n), (0, cut)]);
                assert_eq!(turned.result(), (std::vec![NAME], 0), "{cut} turned round");
                let again = Line::parts(&message, &[(0, cut), (0, cut), (cut / 2, n), (cut, n)]);
                assert_eq!(
                    again.result(),
                    (std::vec![NAME; again.names.len().max(1)], 0),
                    "{cut} repeated"
                );
            }
            let single: Vec<_> = (0..n).map(|i| (i, i + 1)).collect();
            assert_eq!(Line::parts(&message, &single).result(), (std::vec![NAME], 0));
        }
    }

    #[test]
    fn a_byte_with_two_values_makes_the_name_unreadable() {
        for (real, other) in [
            (record(&hello(NAME)), record(&hello(b"harmles.example"))),
            (request(NAME), request(b"harmles.example")),
        ] {
            let n = real.len();
            let cut = n - 20;
            for order in [[&other, &real], [&real, &other]] {
                let mut line = Line::parts(&real, &[(0, cut)]);
                line.at(cut, &order[0][cut..]);
                line.at(cut, &order[1][cut..]);
                assert_eq!(line.unreadable, 1);
            }
            // The other one whole, then the real one in parts, also turned round.
            for parts in [[(0, cut), (cut, n)], [(cut, n), (0, cut)]] {
                let mut line = Line::new();
                line.at(0, &other);
                for (from, to) in parts {
                    line.at(from, &real[from..to]);
                }
                assert_eq!(line.names.last().unwrap(), NAME);
            }
            // A SYN with another number, before or between the parts.
            for before in [true, false] {
                let mut line = Line::new();
                if before {
                    line.send(5, SYN, &[]);
                }
                line.at(cut, &real[cut..]);
                if !before {
                    line.send(5, SYN, &[]);
                }
                line.at(0, &real[..cut]);
                assert!(line.unreadable > 0 || line.names == [NAME]);
            }
        }
    }

    #[test]
    fn a_name_after_something_made_up_is_found_or_unreadable() {
        for real in [record(&hello(NAME)), request(NAME)] {
            let n = real.len();
            let other = record(&hello(b"harmless.example"));
            for fake in [&b"x"[..], &[b'x'; 900], &other, &other[..30]] {
                for place in [0, 30, 5000, 1 << 30] {
                    for flags in [0x18, 0x19, 0x1c] {
                        for cut in 1..n {
                            for parts in [[(0, cut), (cut, n)], [(cut, n), (0, cut)]] {
                                let mut line = Line::new();
                                line.send((u32::MAX - 19).wrapping_add(place), flags, fake);
                                for (from, to) in parts {
                                    line.at(from, &real[from..to]);
                                }
                                let seen = line.unreadable > 0 || line.names.iter().any(|name| name == NAME);
                                assert!(seen, "{place} {flags} {parts:?} {}", fake.len());
                            }
                        }
                    }
                }
            }
        }
    }

    /// Other connections begin messages until every slot is theirs.
    fn others_take_the_slots(reader: &mut NameReader) {
        for i in 0..NAME_SLOTS {
            let mut tcp = std::vec![0; 20];
            (tcp[4], tcp[12]) = (i as u8, 0x50);
            tcp.extend(&record(&hello(NAME))[..50]);
            assert_eq!(reader.read(&mut NameFlow::default(), &tcp), Reading::Going);
        }
    }

    #[test]
    fn a_connection_on_the_same_ports_is_read_like_a_first_one() {
        for message in [record(&hello(NAME)), request(NAME)] {
            for (gap, whole) in [(1 << 20, false), (1 << 21, false), (3000, true), (1 << 31, true)] {
                let mut line = Line::parts(&message, &[(0, 30), (30, message.len())]);
                line.send((u32::MAX - 19).wrapping_add(message.len() as u32), 0x11, &[]);
                let start = (u32::MAX - 19).wrapping_add(gap);
                line.send(start.wrapping_sub(1), SYN, &[]);
                line.send(start, 0x18, &message[..40]);
                line.send(start.wrapping_add(40), 0x18, &message[40..]);
                let expected = if whole {
                    (std::vec![NAME], 1)
                } else {
                    (std::vec![NAME, NAME], 0)
                };
                assert_eq!(line.result(), expected, "{gap}");
            }
        }
    }

    /// nginx 1.24, Apache 2.4 or OpenSSL 3.0 goes by the name `blocked.example` in each of these.
    #[test]
    fn what_servers_take_is_read() {
        let host = "HTTP/1.1\r\nHost: blocked.example\r\n\r\n";
        let mut messages: Vec<Vec<u8>> = [
            "\r\nGET / ",
            "\n\r\n\r\nGET / ",
            "PROPFIND / ",
            "get / ",
            "X-ANY.1! / ",
            "GET  /  ",
        ]
        .iter()
        .map(|start| [start.as_bytes(), host.as_bytes()].concat())
        .collect();
        for line in [
            "GET / HTTP/2.0\r\nHost: blocked.example",
            "GET  http://blocked.example/ HTTP/1.1\r\nHost: harmless.example",
            "GET HTTP://blocked.example HTTP/1.1\r\nHost: harmless.example",
            "GET https://blocked.example/ HTTP/1.1\r\nHost: Blocked.example",
            "GET ftp://blocked.example/ HTTP/1.1",
            "CONNECT blocked.example HTTP/1.1\r\nHost: harmless.example",
        ] {
            messages.push([line.as_bytes(), b"\r\n\r\n"].concat());
        }
        let whole = hello(NAME);
        let empty = record(&[]);
        messages.push([&empty, &empty, &record(&whole)[..]].concat());
        messages.push([&record(&whole[..1]), &empty, &record(&whole[1..])[..]].concat());
        let mut version = whole.clone();
        version[4] = 0x7f;
        messages.push(record(&version));
        let mut long = [&whole[..], &std::vec![0; 70_000]].concat();
        let size = (long.len() - 4) as u32;
        long[1..4].copy_from_slice(&size.to_be_bytes()[1..]);
        messages.push(record(&long[..3000]));
        for message in &messages {
            let n = message.len();
            for cut in 1..n.min(200) {
                let mut line = Line::parts(message, &[(0, cut), (cut, n)]);
                line.names.iter_mut().for_each(|name| name.make_ascii_lowercase());
                assert_eq!(
                    line.result(),
                    (std::vec![NAME], 0),
                    "{cut} {}",
                    message.escape_ascii()
                );
            }
        }
        // Servers differ in which name counts.
        for text in [
            "GET https://blocked.example/ HTTP/1.1\r\nHost: harmless.example\r\n\r\n",
            "GET / HTTP/1.1\r\nHost:\r\n blocked.example\r\n\r\n",
        ] {
            assert_eq!(
                Line::parts(text.as_bytes(), &[(0, text.len())]).unreadable,
                1,
                "{text}"
            );
        }
        for text in [
            "EHLO a.example\r\n",
            "SSH-2.0-x\r\n",
            "INVITE sip:a@b.example SIP/2.0\r\n",
            "word word,",
        ] {
            assert!(matches!(scan(text.as_bytes()), Scan::No), "{text}");
        }
    }

    /// A server takes the urgent byte out of the text, so the name it reads is another one.
    #[test]
    fn urgent_data_makes_the_name_unreadable() {
        for real in [request(b"bloXcked.example"), record(&hello(b"bloXcked.example"))] {
            let mut line = Line::new();
            line.send(u32::MAX - 19, 0x18 | URG, &real);
            assert_eq!(line.result(), (std::vec![], 1));
            let mut line = Line::new();
            line.send(u32::MAX - 19, 0x10 | URG, &[]);
            line.at(0, &real);
            assert_eq!(line.unreadable, 1);
        }
        let mut line = Line::new();
        line.at(0, b"\xff\xfd\x03 login\r\n");
        line.send(u32::MAX - 9, 0x18 | URG, b"\xff\xf2");
        assert_eq!(line.result(), (std::vec![], 0));
    }

    /// A server ignores what is far from the byte that it waits for, so it must not hide the rest of the message.
    #[test]
    fn a_segment_from_elsewhere_does_not_end_the_reading() {
        for real in [record(&hello(NAME)), request(NAME)] {
            for place in [
                1u32 << 21,
                1 << 30,
                1 << 31,
                (1 << 31) + 9,
                0u32.wrapping_sub(1 << 21),
                70_000,
            ] {
                for flags in [SYN, 4, 0x11, 0x14, 0x18, 0x18 | URG] {
                    for cut in 1..real.len() {
                        for before in [false, true] {
                            let junk = [0u8; 9];
                            let p = if flags & 0x08 != 0 { &junk[..] } else { &[] };
                            let mut line = Line::new();
                            if !before {
                                line.at(0, &real[..cut]);
                            }
                            line.send((u32::MAX - 19).wrapping_add(place), flags, p);
                            if before {
                                line.at(0, &real[..cut]);
                            }
                            line.at(cut, &real[cut..]);
                            assert_eq!(line.names, [NAME], "{place} {flags} {cut} {before}");
                        }
                    }
                }
            }
        }
    }

    /// The client did not take the reset that ended its connection, and goes on for a while.
    #[test]
    fn a_second_client_hello_is_read() {
        // After a HelloRetryRequest OpenSSL takes the name of the second one, with these records before it.
        const CIPHERS: &[u8] = &[0x14, 3, 3, 0, 1, 1];
        const WARNING: &[u8] = &[0x15, 3, 3, 0, 2, 1, 90];
        let (first, second) = (record(&hello(b"first.example")), record(&hello(NAME)));
        let pieces = hello(NAME);
        let pieces = [&record(&pieces[..3])[..], CIPHERS, WARNING, &record(&pieces[3..])].concat();
        for between in [
            &[][..],
            CIPHERS,
            WARNING,
            &[CIPHERS, CIPHERS, WARNING, CIPHERS].concat(),
        ] {
            for second in [&second, &pieces] {
                let all = [&first[..], between, second].concat();
                let line = Line::parts(&all, &[(0, first.len()), (first.len(), all.len())]);
                assert_eq!(line.result(), (vec![&b"first.example"[..], NAME], 0));
                let line = Line::parts(&all, &[(0, all.len())]);
                assert_eq!(line.result(), (vec![], 1)); // both at once
                for cut in first.len() + 1..all.len() {
                    let line = Line::parts(&all, &[(0, first.len()), (first.len(), cut), (cut, all.len())]);
                    assert_eq!(line.result(), (vec![&b"first.example"[..], NAME], 0), "{cut}");
                    let line = Line::parts(&all, &[(0, cut), (cut, all.len())]);
                    assert!(
                        line.unreadable == 1 || line.names.contains(&NAME.to_vec()),
                        "{cut}"
                    );
                }
            }
        }
        // What clients send in the same places otherwise says nothing.
        for after in [
            CIPHERS,
            &[CIPHERS, &[0x17, 3, 3, 0, 1, 7]].concat(),
            &[0x17, 3, 3],
            WARNING,
        ] {
            let line = Line::parts(&[&first, after].concat(), &[(0, first.len() + after.len())]);
            assert_eq!(line.result(), (vec![&b"first.example"[..]], 0));
            let line = Line::parts(
                &[&first, after].concat(),
                &[(0, first.len()), (first.len(), first.len() + after.len())],
            );
            assert_eq!(line.result(), (vec![&b"first.example"[..]], 0));
            assert_eq!(line.flow.state, PLAIN);
        }
    }

    #[test]
    fn a_beginning_from_behind_does_not_hide_what_follows() {
        let (first, second) = (record(&hello(b"first.example")), record(&hello(NAME)));
        let all = [&first[..], &second].concat();
        let n = first.len();
        for made_up in 1..n {
            for cut in 1..second.len() {
                // The server has these bytes, so it ignores them. For us they would take the real beginning in.
                let mut line = Line::parts(&all, &[(0, n)]);
                line.at(n - made_up, &second[..made_up]);
                line.at(n, &second[..cut]);
                line.at(n + cut, &second[cut..]);
                let seen =
                    line.unreadable > 0 || line.names.contains(&NAME.to_vec()) || line.flow.state >= READING;
                assert!(seen, "{made_up} {cut}");
            }
        }
        // The same message again in smaller parts is no lie.
        let line = Line::parts(
            &all,
            &[(0, n), (0, 30), (30, n), (n, n + 30), (n + 30, all.len())],
        );
        assert_eq!(
            line.result(),
            (vec![&b"first.example"[..], b"first.example", NAME], 0)
        );
    }

    #[test]
    fn what_comes_after_the_end_does_not_spoil_the_next_connection() {
        for real in [record(&hello(NAME)), request(NAME)] {
            for late in [&[0x17u8, 3, 3, 0, 9][..], b"x", &real[..30], &real[50..], &real] {
                for place in [0, 30, real.len(), 3000, 300_000] {
                    let mut line = Line::parts(&real, &[(0, 40), (40, real.len())]);
                    let end = (u32::MAX - 19).wrapping_add(real.len() as u32);
                    line.send(end, 4, &[]);
                    line.at(place, late);
                    let names = line.names.len();
                    let start = end.wrapping_add(1 << 21);
                    line.send(start.wrapping_sub(1), SYN, &[]);
                    line.send(start, 0x18, &real[..40]);
                    line.send(start.wrapping_add(40), 0x18, &real[40..]);
                    assert_eq!(line.names.len(), names + 1, "{place} {}", late.len());
                }
            }
        }
    }

    /// The server went away unseen, and the ports are used again while the reader still waits.
    #[test]
    fn another_connection_during_the_reading_is_not_missed() {
        for real in [record(&hello(NAME)), request(NAME)] {
            for place in [5000u32, 1 << 21, 1 << 31, 0u32.wrapping_sub(5000)] {
                for cut in 1..=real.len() {
                    let mut line = Line::parts(&record(&hello(b"harmless.example")), &[(0, 30)]);
                    let start = (u32::MAX - 19).wrapping_add(place);
                    line.send(start.wrapping_sub(1), SYN, &[]);
                    line.send(start, 0x18, &real[..cut]);
                    line.send(start.wrapping_add(cut as u32), 0x18, &real[cut..]);
                    assert!(line.unreadable > 0 || line.names == [NAME], "{place} {cut}");
                }
            }
        }
    }

    /// The place of a made-up message goes to other connections before the real one is complete.
    #[test]
    fn a_name_is_not_lost_with_its_place() {
        let real = b"GET http://blocked.example/ HTTP/1.1\r\n\r\n";
        let other = record(&hello(b"harmless.example"));
        let mut line = Line::new();
        line.at(0, &real[..10]);
        line.at(10, &other);
        for i in 0..NAME_SLOTS as u32 {
            let mut flow = NameFlow::default();
            let mut tcp = [0; 21];
            (tcp[4], tcp[12], tcp[20]) = (i as u8, 0x50, b'G');
            assert_eq!(line.reader.read(&mut flow, &tcp), Reading::Going);
        }
        line.at(14, &real[14..30]);
        line.at(10, &real[10..14]);
        line.at(30, &real[30..]);
        assert!(line.unreadable > 0);
    }

    /// The rest of the real message came while a made-up whole one stood in its place, and then the connection ends.
    #[test]
    fn a_shorter_beginning_at_the_same_place_does_not_end_unseen() {
        let real = request(NAME);
        let mut line = Line::new();
        line.send(u32::MAX - 19, 4, &record(&hello(b"harmless.example")));
        line.at(4, &real[4..]);
        line.at(0, b"GET / HTTP/1.1\r\nHost: harmless.example\r\n\r\n");
        line.at(0, &real[..4]);
        line.send(u32::MAX - 19 + 10, 0x11, &[]);
        assert!(line.unreadable > 0);
    }

    /// A piece from the middle begins with letters, as a request does, after something made up spoiled what was there.
    #[test]
    fn a_piece_that_looks_like_a_beginning_does_not_forget_the_rest() {
        let real = b"\r\nPOST https://blocked.example/ HTTP/1.1\r\nHost: harmless.example\r\n\r\n";
        let mut line = Line::new();
        line.at(0, &real[..8]);
        line.at(10, &[7; 21]);
        line.at(8, &real[8..10]);
        line.at(15, &real[15..35]);
        line.at(35, &real[35..]);
        line.at(10, &real[10..15]);
        assert!(line.unreadable > 0);

        let real = b"\r\nPROPFIND https://blocked.example/ HTTP/1.1\r\nHost: harmless.example\r\n\r\n";
        let mut line = Line::new();
        line.at(0, &real[..10]);
        line.at(10, &real[10..19]);
        line.at(19, b"GET / HTTP/1.1\r\nHost: harmless.example\r\n\r\n");
        others_take_the_slots(&mut line.reader);
        line.at(19, &real[19..30]);
        line.at(30, &real[30..]);
        assert!(line.unreadable > 0);
    }

    /// Every byte that the server takes is sent, in any order and with anything made up in between. The name must
    /// have been found, or the connection must count as unreadable or as not read completely.
    #[test]
    fn nothing_made_up_hides_a_name() {
        let mut x = 0x9E37_79B9_7F4A_7C15u64 + std::env::var("SEED").map_or(0, |n| n.parse().unwrap());
        let mut roll = move |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 20) as usize % n
        };
        for round in 0..std::env::var("ROUNDS").map_or(100_000, |n| n.parse().unwrap()) {
            let mut inner = hello(NAME);
            let other = record(&hello(b"harmless.example"));
            inner[7..38].copy_from_slice(&other[..31]); // a second beginning in the random bytes
            let real = match roll(3) {
                0 => record(&inner),
                1 => [record(&inner[..40]), record(&inner[40..])].concat(),
                _ => [
                    &b"POST / HTTP/1.1\r\nX: "[..],
                    &other,
                    b"\r\nHost: ",
                    NAME,
                    b"\r\n\r\n",
                ]
                .concat(),
            };
            let mut cuts = [
                0,
                roll(real.len()),
                roll(real.len()),
                roll(real.len()),
                real.len(),
            ];
            cuts.sort_unstable();
            let mut parts: Vec<_> = cuts.windows(2).map(|w| (w[0], w[1])).collect();
            let mut line = Line::new();
            let mut log = Vec::new();
            while !parts.is_empty() {
                if roll(12) == 0 {
                    others_take_the_slots(&mut line.reader);
                    log.push((0, 0, 0, 10));
                }
                if roll(2) == 0 {
                    let (from, to) = parts.swap_remove(roll(parts.len()));
                    log.push((from, 0x18, to - from, 9));
                    line.at(from, &real[from..to]);
                    continue;
                }
                let place = [0, roll(120), roll(120), 5000, 1 << 30, usize::MAX - 50, 1 << 21][roll(7)];
                let flags = [0x18, 0x18, 0x11, 4, 0x19, SYN][roll(6)];
                if flags == SYN && roll(2) == 0 {
                    line.at(roll(120), &[]);
                    line.send(5, 0x11, &[]);
                }
                let kind = roll(6);
                let fake = match kind {
                    0 => &[][..],
                    1 => &b"xyz"[..],
                    2 => &other,
                    3 => &other[..1 + roll(40)],
                    4 => &real[roll(real.len())..],
                    _ => &b"GET / HTTP/1.1\r\nHost: harmless.example\r\n\r\n"[..],
                };
                log.push((place, flags, fake.len(), kind));
                line.send((u32::MAX - 19).wrapping_add(place as u32), flags, fake);
            }
            let seen = line.unreadable > 0 || line.flow.state == READING || line.flow.state == SURE;
            assert!(
                seen || line.names.iter().any(|name| name == NAME),
                "{round} {log:?}"
            );
        }
    }

    #[test]
    fn what_cannot_be_completed_is_unreadable_and_other_protocols_are_nothing() {
        let long = record(
            &[
                &[1, 0, 0x20, 0, 3, 3][..],
                &[0; 36],
                &[0x1f, 0, 0, 9, 0x1e, 0],
                &[0; 5000],
            ]
            .concat(),
        );
        assert_eq!(
            Line::parts(&long, &[(0, 1400), (1400, 2800), (2800, 4200)]).result(),
            (std::vec![], 1)
        );
        let mut line = Line::parts(&record(&hello(NAME)), &[(0, 50)]);
        for i in 0..20 {
            line.at(200 + i, b"x");
        }
        assert_eq!(line.result(), (std::vec![], 1));
        for other in [
            &b"SSH-2.0-x\r\n"[..],
            b"GETTING started\n",
            b"GET x\r\nHost: a\r\n\r\n",
            b"\x16\x03\x03\0\x04\x02\0\0\0",
            b"\x16",
        ] {
            assert_eq!(Line::parts(other, &[(0, other.len())]).result(), (std::vec![], 0));
        }
        let mut late = Line::parts(b"EHLO a\r\n", &[(0, 8)]);
        late.at(8, &record(&hello(NAME))); // STARTTLS
        assert_eq!(late.result(), (std::vec![NAME], 0));
    }

    #[test]
    fn a_connection_whose_slot_was_taken_is_unreadable() {
        let message = record(&hello(NAME));
        let mut line = Line::parts(&message, &[(0, 50)]);
        others_take_the_slots(&mut line.reader);
        line.at(50, &message[50..]);
        assert_eq!(line.result(), (std::vec![], 1));
    }
}
