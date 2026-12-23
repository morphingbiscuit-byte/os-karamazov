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

pub const QUIC_SLOTS: usize = 128;
/// Messages whose place was taken, of which only the keys are kept.
const PUSHED_OUT: usize = 256;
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
/// Packets in one datagram that no key opens. Real clients send none, and each costs the work of several keys.
const SHUT_MAX: usize = 4;
/// Packets with parts of one ClientHello.
const PARTS_MAX: u8 = 100;
/// Messages of the same flow whose keys are tried for a packet with an unknown connection ID.
const TRIES: usize = 4;
/// Packet numbers that a client leaves out at most. The first one of real clients is low, too.
const JUMP: u32 = 64;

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
    /// Where the last message begins: after a HelloRetryRequest there is a second one.
    from: u16,
    parts: u8,
    done: bool,
    /// A byte came with two values.
    odd: bool,
    second_version: bool,
    /// A packet number was much higher than the one before. If it was made up, the numbers of the real packets cannot be
    /// completed as the server does.
    jumped: bool,
    server_id: Id,
    client_id: Id,
    keys: Keys,
    seen: [u8; NAME_BYTES / 8],
    data: [u8; NAME_BYTES],
}

/// What is left of a message whose place was taken.
#[repr(C)]
#[derive(Clone, Copy)]
struct Old {
    /// As in `Slot`. 0: none
    used: u32,
    owner: u32,
    next: u32,
    second_version: bool,
    jumped: bool,
    server_id: Id,
    keys: Keys,
}

impl Old {
    const EMPTY: Self = Self {
        used: 0,
        owner: 0,
        next: 0,
        second_version: false,
        jumped: false,
        server_id: Id::EMPTY,
        keys: Keys::EMPTY,
    };
}

/// `quic_reader_t` in C, which only knows its size and that zeros are the empty one.
#[repr(C)]
pub struct QuicReader {
    clock: u32,
    pushed_out: u32,
    slot: [Slot; QUIC_SLOTS],
    old: [Old; PUSHED_OUT],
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
    /// Of an Initial packet that ends before its header or its length says.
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
    let kind = (first >> 4 & 3).wrapping_sub(u8::from(second_version)) & 3;
    if kind == 3 {
        return None; // Retry has nothing after it
    }
    let ids = text.0;
    let mut header = || {
        let ids = (text.id()?, text.id()?);
        if kind == 0 {
            text.string()?; // token
        }
        Some((ids, text.size()?))
    };
    let Some(((to, from), size)) = header() else {
        // A server drops a packet with a longer ID. Otherwise the rest is in the next fragment of the IP packet.
        let long = |at: usize| ids.get(at).is_some_and(|n| usize::from(*n) > ID_MAX);
        let wrong = long(0) || ids.first().is_some_and(|n| long(usize::from(*n) + 1));
        return (kind == 0 && !wrong).then_some((Kind::CutInitial, &[]));
    };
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

/// Whether a datagram may begin a connection, also behind packets that a server passes over.
pub fn may_begin(mut datagram: &[u8]) -> bool {
    for _ in 0..PACKETS_MAX {
        match next_packet(datagram) {
            Some((Kind::Later, rest)) => datagram = rest,
            other => return other.is_some(),
        }
    }
    true
}

/// Takes the CRYPTO frames (RFC 9000, section 19). `None` for a frame that must not be in an Initial packet.
/// Otherwise whether there was a CRYPTO frame.
fn frames(text: &[u8], mut take: impl FnMut(usize, &[u8])) -> Option<bool> {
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
                take(at, text.string()?);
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

impl Slot {
    const EMPTY: Self = Self {
        used: 0,
        owner: 0,
        next: 0,
        len: 0,
        from: 0,
        parts: 0,
        done: false,
        odd: false,
        second_version: false,
        jumped: false,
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

    /// Looks at the last message, and at the one after it if that one has been read.
    fn scan(&mut self) -> Scan {
        loop {
            let from = usize::from(self.from);
            let have = self.data.get(from..usize::from(self.len)).unwrap_or(&[]);
            let mut more = false;
            let mut total = 0;
            let found = match have {
                [1, a, b, c, ..] => {
                    total = 4 + (usize::from(*a) << 16 | usize::from(*b) << 8 | usize::from(*c));
                    more = have.len() > total;
                    hello_name(have.get(..total).unwrap_or(have), total)
                }
                [] | [1, ..] => Scan::More,
                _ => Scan::No,
            };
            if found.unfinished() && (from + have.len() == NAME_BYTES || self.parts >= PARTS_MAX) {
                return Scan::Bad;
            }
            if !more || matches!(found, Scan::Bad) {
                return found;
            }
            if !self.done {
                return Scan::Bad; // the second one comes after an answer of the server
            }
            self.from = (from + total) as u16; // below NAME_BYTES
            self.done = false;
        }
    }
}

impl QuicReader {
    pub const fn new() -> Self {
        Self {
            clock: 0,
            pushed_out: 0,
            slot: [Slot::EMPTY; QUIC_SLOTS],
            old: [Old::EMPTY; PUSHED_OUT],
        }
    }

    /// For a packet that none of the last messages of the flow could open: the older one that it has a part of, and its
    /// text. That message is read again, because its bytes can no longer be compared. Otherwise whether the server may
    /// be able to open it. `before`: the last one that was tried.
    fn pushed_out<'a>(
        &self,
        f: &NameFlow,
        p: &Initial<'_>,
        before: u32,
        text: &'a mut [u8],
    ) -> Result<(Old, &'a [u8]), bool> {
        let kept = self.slot.iter().filter(|s| s.used != 0 && s.owner == f.start);
        let old = self.old.iter().filter(|s| s.used != 0 && s.owner == f.start);
        let lost = kept.clone().count() + old.clone().count() < usize::from(f.mark);
        if lost || kept.clone().any(|s| s.used < before) {
            return Err(true);
        }
        let mut before = u32::MAX;
        for _ in 0..TRIES {
            let Some(s) = old.clone().filter(|s| s.used < before).max_by_key(|s| s.used) else {
                return Err(false);
            };
            before = s.used;
            let mut s = *s;
            if let Some(size) = s.keys.open(p.packet, p.at, &mut s.next, text).map(<[u8]>::len) {
                let text = text.get(..size).unwrap_or(&[]);
                let part = text.is_empty() || frames(text, |_, _| {}) != Some(false);
                return if part { Ok((s, text)) } else { Err(false) };
            }
            if s.jumped {
                return Err(true);
            }
        }
        Err(old.clone().any(|s| s.used < before))
    }

    /// The message that the packet belongs to, and its text. If it cannot be opened, whether the server may be able to.
    fn message<'a>(
        &mut self,
        f: &mut NameFlow,
        p: &Initial<'_>,
        text: &'a mut [u8],
    ) -> Result<(usize, &'a [u8]), bool> {
        // One whose number is in the packet, then the last ones of this flow: a server gives itself another number.
        let known = self
            .slot
            .iter()
            .position(|s| s.used != 0 && s.second_version == p.second_version && s.server_id.get() == p.to);
        let mut before = u32::MAX;
        let mut unsure = false;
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
            let expected = slot.next;
            if let Some(size) = slot
                .keys
                .open(p.packet, p.at, &mut slot.next, text)
                .map(<[u8]>::len)
            {
                slot.jumped |= slot.next > expected.saturating_add(JUMP);
                return Ok((index, text.get(..size).unwrap_or(&[])));
            }
            unsure |= slot.jumped;
        }
        if known.is_some() {
            return Err(unsure);
        }
        let mut new = Old {
            second_version: p.second_version,
            server_id: Id::new(p.to),
            keys: Keys::new(p.second_version, p.to, true),
            ..Old::EMPTY
        };
        let size = new
            .keys
            .open(p.packet, p.at, &mut new.next, text)
            .map(<[u8]>::len);
        let text = if let Some(size) = size {
            new.jumped = new.next > JUMP;
            text.get(..size).unwrap_or(&[])
        } else if unsure || f.start == 0 {
            return Err(unsure);
        } else {
            let (old, text) = self.pushed_out(f, p, before, text)?;
            new = old;
            text
        };
        self.clock = self.clock.checked_add(1).unwrap_or(1);
        if f.start == 0 {
            f.start = self.clock;
        }
        // Free ones first, then finished ones, then the oldest.
        let order = |s: &Slot| (s.used != 0, !s.done, s.used);
        let Some((index, slot)) = self.slot.iter_mut().enumerate().min_by_key(|(_, s)| order(s)) else {
            return Err(false);
        };
        if slot.used != 0 {
            if let Some(old) = self.old.get_mut(self.pushed_out as usize % PUSHED_OUT) {
                *old = Old {
                    used: slot.used,
                    owner: slot.owner,
                    next: slot.next,
                    second_version: slot.second_version,
                    jumped: slot.jumped,
                    server_id: slot.server_id,
                    keys: slot.keys,
                };
            }
            self.pushed_out = self.pushed_out.wrapping_add(1);
        }
        slot.used = self.clock;
        slot.owner = f.start;
        slot.next = new.next;
        slot.jumped = new.jumped;
        slot.len = 0;
        slot.from = 0;
        slot.parts = 0;
        slot.done = false;
        slot.odd = false;
        slot.second_version = new.second_version;
        slot.server_id = new.server_id;
        slot.client_id = Id::new(p.from);
        slot.keys = new.keys;
        slot.seen = [0; NAME_BYTES / 8];
        f.len = f.len.saturating_add(1);
        f.mark = f.mark.saturating_add(1);
        Ok((index, text))
    }

    /// `shut` counts the packets that no key opens.
    fn initial(&mut self, f: &mut NameFlow, p: &Initial<'_>, shut: &mut usize) -> Reading {
        let mut text = [0; TEXT_MAX];
        let (index, text) = match self.message(f, p, &mut text) {
            Ok(found) => found,
            Err(unsure) => {
                *shut += 1;
                return if unsure {
                    Reading::Unreadable
                } else {
                    Reading::Nothing
                };
            }
        };
        f.slot = index as u8; // below QUIC_SLOTS
        let Some(slot) = self.slot.get_mut(index) else {
            return Reading::Nothing;
        };
        f.ticket = slot.used as u16;
        // A packet without a frame is as wrong as one with a frame that does not belong there, or too long for us.
        let any = if text.is_empty() {
            None
        } else {
            frames(text, |at, p| slot.put(at, p))
        };
        if any == Some(false) {
            return Reading::Nothing;
        }
        slot.parts = slot.parts.saturating_add(1);
        let finished = slot.done;
        let found = if any.is_none() || slot.odd {
            slot.odd = true;
            Scan::Bad
        } else {
            slot.scan()
        };
        if finished && !slot.done {
            f.len = f.len.saturating_add(1); // a second message has begun
        }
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
    /// `f.len` is not zero, parts of so many messages are missing. `f.mark` counts all messages.
    pub fn read(&mut self, f: &mut NameFlow, datagram: &[u8]) -> Reading {
        let mut result = Reading::Nothing;
        let mut rest = datagram;
        let mut shut = 0;
        for n in 0..=PACKETS_MAX {
            let Some((kind, after)) = next_packet(rest) else {
                break;
            };
            if n == PACKETS_MAX {
                return Reading::Unreadable; // no client sends so many, and a server may read them all
            }
            let new = match kind {
                Kind::Initial(p) => self.initial(f, &p, &mut shut),
                Kind::CutInitial => Reading::Unreadable, // rest in another fragment of the IP packet, or ignored
                Kind::Later if f.len != 0 => {
                    f.len = 0;
                    Reading::Unreadable
                }
                Kind::Early | Kind::Later => Reading::Nothing,
            };
            if shut > SHUT_MAX {
                return Reading::Unreadable; // the rest is not looked at
            }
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
        with(second, keys_of, to, &[], 0, frames)
    }

    fn with(second: bool, keys_of: &[u8], to: &[u8], token: &[u8], number: u32, frames: &[u8]) -> Vec<u8> {
        let version = if second { VERSION_2 } else { VERSION_1 };
        let mut out = [&[0xc3 | u8::from(second) << 4][..], &version.to_be_bytes()].concat();
        for id in [to, FROM] {
            out.push(id.len() as u8);
            out.extend(id);
        }
        out.extend((0x4000 | token.len() as u16).to_be_bytes());
        out.extend(token);
        let size = frames.len().max(4) + 4 + 16;
        out.extend((0x4000 | size as u16).to_be_bytes());
        let at = out.len();
        out.extend(number.to_be_bytes());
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
    fn packets_that_nobody_can_open_are_few_or_unreadable() {
        let h = hello(NAME, 0);
        for n in 0..=SHUT_MAX + 1 {
            let shut: Vec<_> = (0..n)
                .flat_map(|i| packet(false, b"other", &[i as u8; 8], &[1]))
                .collect();
            let reading = reader().read(&mut NameFlow::default(), &[shut, first(&crypto(0, &h))].concat());
            assert_eq!(matches!(reading, Reading::Unreadable), n > SHUT_MAX, "{n}");
            assert_eq!(name(reading).is_some(), n <= SHUT_MAX, "{n}");
        }
    }

    #[test]
    fn nothing_hides_a_real_packet() {
        let (h, other) = (hello(NAME, 0), hello(b"harmless.example", 0));
        // A long token, as a server may ask for one.
        for size in [16, 1100, 1190, 1400] {
            let p = with(false, TO, TO, &vec![7; size], 0, &crypto(0, &h));
            assert_eq!(
                name(reader().read(&mut NameFlow::default(), &p)).as_deref(),
                Some(NAME),
                "{size}"
            );
        }
        // The server never got the high number, so it completes the next one in another way.
        for number in [100, 1 << 16, 1 << 30, u32::MAX] {
            for id in [TO, &[9; 20]] {
                let (mut r, mut f) = (reader(), NameFlow::default());
                r.read(&mut f, &with(false, TO, TO, &[], number, &crypto(0, &other)));
                let mut real = with(false, TO, id, &[], 1, &crypto(0, &h));
                assert_eq!(r.read(&mut f, &real), Reading::Unreadable, "{number}");
                *real.last_mut().unwrap() ^= 1;
                let unsure = if number > JUMP {
                    Reading::Unreadable
                } else {
                    Reading::Nothing
                };
                assert_eq!(r.read(&mut f, &real), unsure, "{number}");
            }
        }
        // Packets that a server passes over.
        let rubbish = [&[0xe3, 0, 0, 0, 1, 8][..], TO, &[0, 5, 1, 2, 3, 4, 5]].concat();
        for n in [1, PACKETS_MAX - 1, PACKETS_MAX, 40] {
            let p = [rubbish.repeat(n), first(&crypto(0, &h))].concat();
            assert!(may_begin(&p));
            let got = reader().read(&mut NameFlow::default(), &p);
            assert_eq!(
                name(got).as_deref(),
                Some(NAME).filter(|_| n < PACKETS_MAX),
                "{n}"
            );
            assert_ne!(got, Reading::Nothing);
        }
        assert!(!may_begin(&rubbish) && !may_begin(&[0x40; 40]) && !may_begin(&[]));
        // The first fragment of an IP packet, wherever it ends.
        let whole = first(&crypto(0, &h));
        for n in 5..whole.len() {
            assert!(may_begin(&whole[..n]));
            assert_eq!(
                reader().read(&mut NameFlow::default(), &whole[..n]),
                Reading::Unreadable,
                "{n}"
            );
        }
    }

    #[test]
    fn a_second_client_hello() {
        let (a, b) = (hello(b"harmless.example", 0), hello(NAME, 0));
        let all = [&a[..], &b].concat();
        let part = |from: usize, to: usize| first(&crypto(from, &all[from..to]));
        let (mut r, mut f) = (reader(), NameFlow::default());
        assert!(name(r.read(&mut f, &part(0, a.len()))).is_some());
        assert_eq!(r.read(&mut f, &part(a.len(), a.len() + 40)), Reading::Going);
        assert_eq!(f.len, 1);
        assert_eq!(
            name(r.read(&mut f, &part(a.len() + 40, all.len()))).as_deref(),
            Some(NAME)
        );
        assert_eq!(f.len, 0);
        // No answer of the server came between them.
        assert_eq!(
            r.read(
                &mut NameFlow::default(),
                &packet(false, &[1; 8], &[1; 8], &crypto(0, &all))
            ),
            Reading::Unreadable
        );
    }

    #[test]
    fn what_comes_for_a_message_without_a_place() {
        let (h, made_up) = (hello(NAME, 0), hello(b"harmless.example", 0));
        for others in [
            0,
            5,
            QUIC_SLOTS,
            QUIC_SLOTS + 5,
            QUIC_SLOTS + PUSHED_OUT - 1,
            QUIC_SLOTS + PUSHED_OUT,
        ] {
            let gone = others >= QUIC_SLOTS + PUSHED_OUT;
            let with = |frames: &[u8]| packet(false, TO, &[9; 20], frames); // the ID that the server gave itself
            let (mut r, mut f) = (reader(), NameFlow::default());
            assert!(name(r.read(&mut f, &first(&crypto(0, &made_up)))).is_some());
            for i in 0..others {
                let id = [&[7; 8][..], &i.to_be_bytes()].concat();
                r.read(&mut NameFlow::default(), &packet(false, &id, &id, &crypto(0, &h)));
            }
            // An acknowledgement says nothing.
            let result = r.read(&mut f, &with(&[2, 0, 0, 0, 0]));
            assert_eq!(
                result,
                if gone {
                    Reading::Unreadable
                } else {
                    Reading::Nothing
                },
                "{others}"
            );
            if !gone {
                // The same message again is read again.
                let again = r.read(&mut f, &with(&crypto(0, &made_up)));
                assert_eq!(name(again).as_deref(), Some(&b"harmless.example"[..]), "{others}");
                assert_eq!(f.len, 0);
            }
        }
        for others in [0, QUIC_SLOTS + 5] {
            let (mut r, mut f) = (reader(), NameFlow::default());
            r.read(&mut f, &first(&crypto(0, &made_up)));
            for i in 0..others {
                let id = [&[7; 8][..], &i.to_be_bytes()].concat();
                r.read(&mut NameFlow::default(), &packet(false, &id, &id, &crypto(0, &h)));
            }
            // A part may have other bytes than those that were read.
            let part = r.read(&mut f, &packet(false, TO, &[9; 20], &crypto(50, &h[50..])));
            let later = r.read(&mut f, &[0x40; 40]);
            assert!([part, later].contains(&Reading::Unreadable), "{others}");
        }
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
