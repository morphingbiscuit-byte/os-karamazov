//! Server names in the first packets of a QUIC connection, versions 1 and 2, also when the TLS ClientHello comes in
//! many pieces, in any order, in several packets or next to other packets. Only in Rust: without this crate
//! `karamazov-dpid` knows the names that nDPI finds.
//!
//! An Initial packet is protected with keys that everybody on the way can derive. One whose tag is wrong is ignored
//! here, because the server ignores it too. The rules for the rest are those of `names`: a byte that comes again with
//! another value makes the name unreadable, and so does a connection that goes on without its ClientHello having been
//! read.

use crate::initial::Keys;
use crate::names::{hello_name, NameFlow, Reading, Scan, NAME_BYTES};

pub const QUIC_SLOTS: usize = 32;
/// The size of what `close` writes.
pub const CLOSE_BYTES: usize = 120;

const ID_MAX: usize = 20;
const VERSION_1: u32 = 1;
const VERSION_2: u32 = 0x6b33_43cf;
/// A packet with more text than this is not read. A ClientHello comes before the size of the path is known, so real
/// ones stay below 1500.
const TEXT_MAX: usize = 2048;
/// Packets in one datagram that are looked at.
const PACKETS_MAX: usize = 16;
/// Packets with parts of one ClientHello.
const PARTS_MAX: u8 = 100;
/// Messages of the same flow whose keys are tried for a packet with an unknown connection ID.
const TRIES: usize = 4;

#[repr(C)]
#[derive(Clone, Copy)]
struct Id {
    bytes: [u8; ID_MAX],
    len: u8,
}

impl Id {
    const EMPTY: Self = Self {
        bytes: [0; ID_MAX],
        len: 0,
    };

    fn new(from: &[u8]) -> Self {
        let mut out = Self::EMPTY;
        for (to, byte) in out.bytes.iter_mut().zip(from) {
            *to = *byte;
            out.len += 1;
        }
        out
    }

    fn get(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or(&[])
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Slot {
    /// 0: free. The higher, the later it was opened.
    used: u32,
    /// `NameFlow::start` of the flow that opened it.
    owner: u32,
    /// The packet number to expect.
    next: u32,
    /// Bytes without a gap.
    len: u16,
    parts: u8,
    done: bool,
    /// A byte came with two values.
    odd: bool,
    second_version: bool,
    server_id: Id,
    client_id: Id,
    keys: Keys,
    seen: [u8; NAME_BYTES / 8],
    data: [u8; NAME_BYTES],
}

/// `quic_reader_t` in C, which only knows its size and that zeros are the empty one.
#[repr(C)]
pub struct QuicReader {
    clock: u32,
    slot: [Slot; QUIC_SLOTS],
}

impl Default for QuicReader {
    fn default() -> Self {
        Self::new()
    }
}

/// Reads numbers and strings from the start of a text.
struct Text<'a>(&'a [u8]);

impl<'a> Text<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let out = self.0.get(..n)?;
        self.0 = self.0.get(n..)?;
        Some(out)
    }

    fn byte(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    /// RFC 9000, section 16
    fn number(&mut self) -> Option<u64> {
        let first = self.byte()?;
        let rest = self.take((1 << (first >> 6)) - 1)?;
        Some(
            rest.iter()
                .fold(u64::from(first & 0x3f), |n, b| n << 8 | u64::from(*b)),
        )
    }

    fn size(&mut self) -> Option<usize> {
        usize::try_from(self.number()?).ok()
    }

    /// A string whose length comes first.
    fn string(&mut self) -> Option<&'a [u8]> {
        let n = self.size()?;
        self.take(n)
    }

    fn id(&mut self) -> Option<&'a [u8]> {
        let n = usize::from(self.byte()?);
        if n > ID_MAX {
            return None;
        }
        self.take(n)
    }
}

struct Initial<'a> {
    second_version: bool,
    to: &'a [u8],
    from: &'a [u8],
    packet: &'a [u8],
    /// Where the packet number begins.
    at: usize,
}

enum Kind<'a> {
    Initial(Initial<'a>),
    /// Of an Initial packet that ends before its length says.
    CutInitial,
    /// Sent with keys that a client has only after the server has read its ClientHello.
    Later,
    /// 0-RTT, which may come before the ClientHello.
    Early,
}

/// The first packet of a datagram, and what follows it.
fn next_packet(datagram: &[u8]) -> Option<(Kind<'_>, &[u8])> {
    let mut text = Text(datagram);
    let first = text.byte()?;
    if first & 0x80 == 0 {
        return (first & 0x40 != 0).then_some((Kind::Later, &[]));
    }
    let version = text.take(4)?.iter().fold(0, |n, b| n << 8 | u32::from(*b));
    let second_version = match version {
        VERSION_1 => false,
        VERSION_2 => true,
        _ => return None,
    };
    let (to, from) = (text.id()?, text.id()?);
    let kind = (first >> 4 & 3).wrapping_sub(u8::from(second_version)) & 3;
    if kind == 3 {
        return None; // Retry has nothing after it
    }
    if kind == 0 {
        text.string()?; // token
    }
    let size = text.size()?;
    let at = datagram.len() - text.0.len();
    if text.take(size).is_none() {
        return (kind == 0).then_some((Kind::CutInitial, &[]));
    }
    let kind = match kind {
        0 => Kind::Initial(Initial {
            second_version,
            to,
            from,
            packet: datagram.get(..at + size)?,
            at,
        }),
        1 => Kind::Early,
        _ => Kind::Later,
    };
    Some((kind, text.0))
}

/// Whether a datagram may begin a connection.
pub fn may_begin(datagram: &[u8]) -> bool {
    matches!(
        next_packet(datagram),
        Some((Kind::Initial(_) | Kind::CutInitial | Kind::Early, _))
    )
}

impl Slot {
    const EMPTY: Self = Self {
        used: 0,
        owner: 0,
        next: 0,
        len: 0,
        parts: 0,
        done: false,
        odd: false,
        second_version: false,
        server_id: Id::EMPTY,
        client_id: Id::EMPTY,
        keys: Keys::EMPTY,
        seen: [0; NAME_BYTES / 8],
        data: [0; NAME_BYTES],
    };

    fn put(&mut self, at: usize, p: &[u8]) {
        for (k, new) in (at..NAME_BYTES).zip(p) {
            let (Some(seen), Some(old)) = (self.seen.get_mut(k >> 3), self.data.get_mut(k)) else {
                break;
            };
            let bit = 1 << (k & 7);
            if *seen & bit != 0 && old != new {
                self.odd = true;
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
    }

    /// Takes the CRYPTO frames (RFC 9000, section 19). `None` for a frame that must not be in an Initial packet.
    /// Otherwise whether there was a CRYPTO frame.
    fn frames(&mut self, text: &[u8]) -> Option<bool> {
        let mut text = Text(text);
        let mut any = false;
        while !text.0.is_empty() {
            match text.number()? {
                0 => {
                    // PADDING: most of a first packet
                    let zeros = text.0.iter().position(|b| *b != 0).unwrap_or(text.0.len());
                    text.take(zeros)?;
                }
                1 => {} // PING
                kind @ (2 | 3) => {
                    text.number()?;
                    text.number()?;
                    let ranges = text.number()?;
                    text.number()?;
                    for _ in 0..ranges {
                        text.number()?;
                        text.number()?;
                    }
                    if kind == 3 {
                        for _ in 0..3 {
                            text.number()?;
                        }
                    }
                }
                6 => {
                    let at = text.size()?;
                    self.put(at, text.string()?);
                    any = true;
                }
                0x1c => {
                    text.number()?;
                    text.number()?;
                    text.string()?;
                }
                _ => return None,
            }
        }
        Some(any)
    }

    fn scan(&self) -> Scan {
        let have = self.data.get(..usize::from(self.len)).unwrap_or(&[]);
        let found = match have {
            [1, a, b, c, ..] => {
                let total = 4 + (usize::from(*a) << 16 | usize::from(*b) << 8 | usize::from(*c));
                hello_name(have.get(..total).unwrap_or(have), total)
            }
            [] | [1, ..] => Scan::More,
            _ => Scan::No,
        };
        if found.unfinished() && (have.len() == NAME_BYTES || self.parts >= PARTS_MAX) {
            return Scan::Bad;
        }
        found
    }
}

impl QuicReader {
    pub const fn new() -> Self {
        Self {
            clock: 0,
            slot: [Slot::EMPTY; QUIC_SLOTS],
        }
    }

    /// The message that the packet belongs to, and its text.
    fn message<'a>(
        &mut self,
        f: &mut NameFlow,
        p: &Initial<'_>,
        text: &'a mut [u8],
    ) -> Option<(usize, &'a [u8])> {
        // One whose number is in the packet, then the last ones of this flow: a server gives itself another number.
        let known = self
            .slot
            .iter()
            .position(|s| s.used != 0 && s.second_version == p.second_version && s.server_id.get() == p.to);
        let mut before = u32::MAX;
        for turn in 0..=TRIES {
            let index = if turn == 0 {
                known
            } else if f.start == 0 {
                None
            } else {
                let mine = self
                    .slot
                    .iter()
                    .enumerate()
                    .filter(|(_, s)| s.owner == f.start && s.used != 0 && s.used < before);
                let last = mine.max_by_key(|(_, s)| s.used);
                before = last.map_or(0, |(_, s)| s.used);
                last.map(|(i, _)| i)
            };
            let Some((index, slot)) = index.and_then(|i| Some((i, self.slot.get_mut(i)?))) else {
                continue;
            };
            if let Some(size) = slot
                .keys
                .open(p.packet, p.at, &mut slot.next, text)
                .map(<[u8]>::len)
            {
                return Some((index, text.get(..size)?));
            }
        }
        if known.is_some() {
            return None;
        }
        let keys = Keys::new(p.second_version, p.to, true);
        let mut next = 0;
        let text = keys.open(p.packet, p.at, &mut next, text)?;
        self.clock = self.clock.checked_add(1).unwrap_or(1);
        if f.start == 0 {
            f.start = self.clock;
        }
        // Free ones first, then finished ones, then the oldest.
        let order = |s: &Slot| (s.used != 0, !s.done, s.used);
        let (index, slot) = self.slot.iter_mut().enumerate().min_by_key(|(_, s)| order(s))?;
        slot.used = self.clock;
        slot.owner = f.start;
        slot.next = next;
        slot.len = 0;
        slot.parts = 0;
        slot.done = false;
        slot.odd = false;
        slot.second_version = p.second_version;
        slot.server_id = Id::new(p.to);
        slot.client_id = Id::new(p.from);
        slot.keys = keys;
        slot.seen = [0; NAME_BYTES / 8];
        f.len = f.len.saturating_add(1);
        Some((index, text))
    }

    fn initial(&mut self, f: &mut NameFlow, p: &Initial<'_>) -> Reading {
        let mut text = [0; TEXT_MAX];
        let Some((index, text)) = self.message(f, p, &mut text) else {
            return Reading::Nothing;
        };
        f.slot = index as u8; // below QUIC_SLOTS
        let Some(slot) = self.slot.get_mut(index) else {
            return Reading::Nothing;
        };
        f.ticket = slot.used as u16;
        // A packet without a frame is as wrong as one with a frame that does not belong there, or too long for us.
        let any = if text.is_empty() { None } else { slot.frames(text) };
        if any == Some(false) {
            return Reading::Nothing;
        }
        slot.parts = slot.parts.saturating_add(1);
        let found = if any.is_none() || slot.odd {
            slot.odd = true;
            Scan::Bad
        } else {
            slot.scan()
        };
        if found.unfinished() {
            return Reading::Going;
        }
        if !slot.done {
            slot.done = true; // kept, to see whether a byte comes again with another value
            f.len = f.len.saturating_sub(1);
        }
        match found {
            Scan::Name(name) => Reading::Found(name),
            Scan::Bad => Reading::Unreadable,
            _ => Reading::Nothing,
        }
    }

    /// `datagram`: what follows the UDP header. `f` belongs to one direction of a flow and starts with zeros. While
    /// `f.len` is not zero, parts of so many messages are missing.
    pub fn read(&mut self, f: &mut NameFlow, datagram: &[u8]) -> Reading {
        let mut result = Reading::Nothing;
        let mut rest = datagram;
        for _ in 0..PACKETS_MAX {
            let Some((kind, after)) = next_packet(rest) else {
                break;
            };
            let new = match kind {
                Kind::Initial(p) => self.initial(f, &p),
                Kind::CutInitial => Reading::Unreadable, // rest in another fragment of the IP packet, or ignored
                Kind::Later if f.len != 0 => {
                    f.len = 0;
                    Reading::Unreadable
                }
                Kind::Early | Kind::Later => Reading::Nothing,
            };
            result = match (result, new) {
                (Reading::Unreadable, _) | (_, Reading::Unreadable) => Reading::Unreadable,
                (Reading::Found(a), Reading::Found(b)) if a != b => Reading::Unreadable,
                (Reading::Found(a), _) => Reading::Found(a),
                (Reading::Going, Reading::Nothing) => Reading::Going,
                (_, new) => new,
            };
            rest = after;
            if rest.is_empty() {
                break;
            }
        }
        result
    }

    /// The Initial packet with which one side of the connection that `read` looked at last tells the other that it
    /// ends (RFC 9000, section 19.19; CONNECTION_REFUSED).
    pub fn close(&self, f: &NameFlow, to_server: bool) -> Option<[u8; CLOSE_BYTES]> {
        let s = self.slot.get(usize::from(f.slot))?;
        if s.used == 0 || f.ticket == 0 || f.ticket != s.used as u16 {
            return None;
        }
        let (to, from) = if to_server {
            (&s.server_id, &s.client_id)
        } else {
            (&s.client_id, &s.server_id)
        };
        // A packet number that the real sender does not reach in its first packets.
        const NUMBER: u32 = 0x0010_0000;
        let version = if s.second_version { VERSION_2 } else { VERSION_1 };
        let mut out = [0; CLOSE_BYTES];
        let mut at = 0;
        let mut add = |bytes: &[u8]| {
            for (to, from) in out.iter_mut().skip(at).zip(bytes) {
                *to = *from;
            }
            at += bytes.len();
        };
        add(&[0xc3 | u8::from(s.second_version) << 4]);
        add(&version.to_be_bytes());
        for id in [to, from] {
            add(&[id.len]);
            add(id.get());
        }
        add(&[0]); // no token
        let number_at = 10 + to.get().len() + from.get().len(); // at most 50
        add(&(0x4000 | (CLOSE_BYTES - number_at) as u16).to_be_bytes());
        add(&NUMBER.to_be_bytes());
        add(&[0x1c, 2, 0, 0]); // then PADDING
        let keys = if to_server {
            s.keys
        } else {
            Keys::new(s.second_version, s.server_id.get(), false)
        };
        keys.seal(&mut out, number_at)?;
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::{boxed::Box, vec, vec::Vec};

    const NAME: &[u8] = b"blocked.example";
    const TO: &[u8] = &[8, 7, 6, 5, 4, 3, 2, 1];
    const FROM: &[u8] = &[1, 2, 3];

    fn hello(name: &[u8], pad: usize) -> Vec<u8> {
        let two = |v: usize| (v as u16).to_be_bytes();
        let n = name.len();
        let list = [
            &[0, 21][..],
            &two(pad),
            &vec![0; pad],
            &[0, 0],
            &two(n + 5),
            &two(n + 3),
            &[0],
            &two(n),
            name,
        ];
        let list = list.concat();
        let body = [
            &[3, 3][..],
            &[7; 32],
            &[0],
            &[0, 2, 0x13, 1],
            &[1, 0],
            &two(list.len()),
            &list,
        ]
        .concat();
        [&[1, 0][..], &two(body.len()), &body].concat()
    }

    fn crypto(at: usize, p: &[u8]) -> Vec<u8> {
        let two = |v: usize| (0x4000 | v as u16).to_be_bytes();
        [&[6][..], &two(at), &two(p.len()), p].concat()
    }

    fn packet(second: bool, keys_of: &[u8], to: &[u8], frames: &[u8]) -> Vec<u8> {
        let version = if second { VERSION_2 } else { VERSION_1 };
        let mut out = [&[0xc3 | u8::from(second) << 4][..], &version.to_be_bytes()].concat();
        for id in [to, FROM] {
            out.push(id.len() as u8);
            out.extend(id);
        }
        out.push(0);
        let size = frames.len().max(4) + 4 + 16;
        out.extend((0x4000 | size as u16).to_be_bytes());
        let at = out.len();
        out.extend([0; 4]);
        out.extend(frames);
        out.resize(at + size, 0);
        Keys::new(second, keys_of, true).seal(&mut out, at).unwrap();
        out
    }

    fn first(frames: &[u8]) -> Vec<u8> {
        packet(false, TO, TO, frames)
    }

    fn name(reading: Reading) -> Option<Vec<u8>> {
        match reading {
            Reading::Found(name) => Some(name.as_bytes().to_vec()),
            _ => None,
        }
    }

    fn reader() -> Box<QuicReader> {
        Box::default()
    }

    #[test]
    fn one_packet_and_both_versions() {
        for second in [false, true] {
            let (mut r, mut f) = (reader(), NameFlow::default());
            let p = packet(second, TO, TO, &crypto(0, &hello(NAME, 9)));
            assert!(may_begin(&p));
            assert_eq!(name(r.read(&mut f, &p)).as_deref(), Some(NAME));
            assert_eq!(f.len, 0);
        }
    }

    #[test]
    fn pieces_in_any_order() {
        let h = hello(NAME, 1500);
        let part = |a: usize, b: usize| crypto(a, &h[a..b]);
        let end = h.len();
        let (mut r, mut f) = (reader(), NameFlow::default());
        // Within a packet with PING, PADDING and ACK between them, over packets, and together in one datagram.
        let one = first(
            &[
                part(900, 1000),
                vec![1, 0, 0],
                part(0, 5),
                vec![2, 0, 0, 0, 0],
                part(5, 400),
            ]
            .concat(),
        );
        let two = [first(&part(1000, end)), first(&part(380, 900))].concat();
        assert_eq!(r.read(&mut f, &one), Reading::Going);
        assert_eq!(f.len, 1);
        assert_eq!(name(r.read(&mut f, &two)).as_deref(), Some(NAME));
        assert_eq!(f.len, 0);
        // Repeated: nothing to say. Repeated with another name: not readable.
        assert_eq!(name(r.read(&mut f, &one)).as_deref(), Some(NAME));
        assert_eq!(
            r.read(
                &mut f,
                &first(
                    &part(0, 100)
                        .iter()
                        .map(|b| b ^ u8::from(*b == 7))
                        .collect::<Vec<_>>()
                )
            ),
            Reading::Unreadable
        );
    }

    #[test]
    fn what_the_server_ignores_changes_nothing() {
        let h = hello(NAME, 0);
        let (mut r, mut f) = (reader(), NameFlow::default());
        assert_eq!(r.read(&mut f, &first(&crypto(0, &h[..50]))), Reading::Going);
        let mut bad = first(&crypto(0, &hello(b"harmless.example", 0)));
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(r.read(&mut f, &bad), Reading::Nothing);
        assert_eq!(
            name(r.read(&mut f, &first(&crypto(50, &h[50..])))).as_deref(),
            Some(NAME)
        );
    }

    #[test]
    fn the_server_gives_itself_another_id() {
        let h = hello(NAME, 0);
        let (mut r, mut f) = (reader(), NameFlow::default());
        assert_eq!(r.read(&mut f, &first(&crypto(0, &h[..50]))), Reading::Going);
        let p = packet(false, TO, &[9; 20], &crypto(50, &h[50..]));
        assert_eq!(name(r.read(&mut f, &p)).as_deref(), Some(NAME));
    }

    #[test]
    fn a_connection_that_goes_on_unread() {
        let h = hello(NAME, 0);
        let (mut r, mut f) = (reader(), NameFlow::default());
        assert_eq!(r.read(&mut f, &[0x40; 40]), Reading::Nothing);
        assert_eq!(r.read(&mut f, &first(&crypto(0, &h[..50]))), Reading::Going);
        assert_eq!(r.read(&mut f, &[0x40; 40]), Reading::Unreadable);
        assert_eq!(r.read(&mut f, &[0x40; 40]), Reading::Nothing);
        // Values that differ, a frame that must not be there, a packet that is cut off.
        let odd = [crypto(0, &h), crypto(60, b"other")].concat();
        assert_eq!(
            r.read(&mut NameFlow::default(), &packet(false, &[1; 8], &[1; 8], &odd)),
            Reading::Unreadable
        );
        assert_eq!(
            r.read(
                &mut NameFlow::default(),
                &packet(false, &[2; 8], &[2; 8], &[8, 0, 0])
            ),
            Reading::Unreadable
        );
        let whole = first(&crypto(0, &h));
        assert_eq!(
            r.read(&mut NameFlow::default(), &whole[..90]),
            Reading::Unreadable
        );
    }

    #[test]
    fn many_at_once() {
        let h = hello(NAME, 0);
        let mut r = reader();
        let mut flows = vec![NameFlow::default(); QUIC_SLOTS + 8];
        for part in [0..50, 50..h.len()] {
            for (i, f) in flows.iter_mut().enumerate().rev() {
                let id = [i as u8; 8];
                let got = r.read(f, &packet(false, &id, &id, &crypto(part.start, &h[part.clone()])));
                if part.start == 0 {
                    assert_eq!(got, Reading::Going);
                } else if i < 8 {
                    // The last ones were kept. Pushed out ones begin again and take their places.
                    assert_ne!(got, Reading::Nothing);
                }
                assert!(!matches!(got, Reading::Found(n) if n.as_bytes() != NAME));
            }
        }
        // Whoever lost its place is not taken for a connection without a name.
        assert_ne!(r.read(&mut flows[QUIC_SLOTS + 7], &[0x40; 40]), Reading::Nothing);
    }

    #[test]
    fn close_can_be_opened_by_the_other_side() {
        for second in [false, true] {
            let (mut r, mut f) = (reader(), NameFlow::default());
            assert_eq!(r.close(&f, true), None);
            r.read(&mut f, &packet(second, TO, TO, &crypto(0, &hello(NAME, 9))));
            for to_server in [false, true] {
                let p = r.close(&f, to_server).unwrap();
                let Some((Kind::Initial(i), [])) = next_packet(&p) else {
                    panic!("not an Initial packet");
                };
                let ids = if to_server { (TO, FROM) } else { (FROM, TO) };
                assert_eq!((i.to, i.from, i.second_version), (ids.0, ids.1, second));
                let mut text = [0; TEXT_MAX];
                let text = Keys::new(second, TO, to_server)
                    .open(i.packet, i.at, &mut 0, &mut text)
                    .unwrap();
                assert_eq!(text[..4], [0x1c, 2, 0, 0]);
                assert!(text[4..].iter().all(|b| *b == 0));
            }
        }
    }

    #[test]
    fn anything_at_all() {
        let h = hello(NAME, 300);
        let good = [first(&crypto(0, &h[..200])), first(&crypto(200, &h[200..]))].concat();
        let (mut r, mut f, mut n) = (reader(), NameFlow::default(), 1u64);
        let mut next = || {
            n ^= n << 13;
            n ^= n >> 7;
            n ^= n << 17;
            n as usize
        };
        for _ in 0..std::env::var("ROUNDS").map_or(1_500, |n| n.parse().unwrap()) {
            let mut p = good.clone();
            for _ in 0..next() % 4 {
                let at = next() % if next() % 2 == 0 { 40 } else { p.len() };
                p[at] = next() as u8;
            }
            p.truncate(next() % (good.len() * 2));
            let _ = (may_begin(&p), r.read(&mut f, &p), r.close(&f, next() % 2 == 0));
            // Frames behind the encryption, too.
            let frames: Vec<u8> = (0..next() % 60)
                .map(|_| {
                    if next() % 2 == 0 {
                        next() as u8 % 8
                    } else {
                        next() as u8
                    }
                })
                .collect();
            let _ = r.read(&mut f, &first(&frames));
        }
    }
}
