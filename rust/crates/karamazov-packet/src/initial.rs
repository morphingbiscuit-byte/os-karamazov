//! The protection of QUIC Initial packets (RFC 9001, section 5 and appendix A; RFC 9369 for version 2): HKDF with
//! SHA-256, AES-128 and GCM.
//!
//! The keys follow from a number that is in the packet itself, so there is no secret here, and tables that are read
//! at places that depend on the data are no weakness. Do not use this code for anything that is secret.

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

fn compress(state: [u32; 8], block: &[u8; 64]) -> [u32; 8] {
    let mut w = [0u32; 64];
    for (to, from) in w.iter_mut().zip(block.chunks_exact(4)) {
        *to = u32::from_be_bytes([from[0], from[1], from[2], from[3]]);
    }
    for i in 16..64 {
        let (x, y) = (w[i - 15], w[i - 2]);
        let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
        let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let mut s = state;
    for (k, w) in K.chunks_exact(8).zip(w.chunks_exact(8)) {
        // Eight rounds, after which every value is back in its place.
        for i in 0..8 {
            let at = |n: usize| s[(n + 8 - i) & 7];
            let (a, b, c, e, f, g) = (at(0), at(1), at(2), at(4), at(5), at(6));
            let t = at(7)
                .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
                .wrapping_add(g ^ (e & (f ^ g)))
                .wrapping_add(k[i])
                .wrapping_add(w[i]);
            s[(11 - i) & 7] = at(3).wrapping_add(t);
            s[(15 - i) & 7] = t
                .wrapping_add(a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22))
                .wrapping_add((a & b) | (c & (a | b)));
        }
    }
    let mut out = state;
    for (to, add) in out.iter_mut().zip(s) {
        *to = to.wrapping_add(add);
    }
    out
}

fn to_bytes(state: [u32; 8]) -> [u8; 32] {
    let mut out = [0; 32];
    for (to, from) in out.chunks_exact_mut(4).zip(state) {
        to.copy_from_slice(&from.to_be_bytes());
    }
    out
}

/// HMAC-SHA-256 with a key of at most 64 bytes, for messages of at most 55.
struct Hmac {
    inner: [u32; 8],
    outer: [u32; 8],
}

impl Hmac {
    fn new(key: &[u8]) -> Self {
        let pad = |with: u8| {
            let mut block = [with; 64];
            for (to, from) in block.iter_mut().zip(key) {
                *to ^= from;
            }
            compress(H0, &block)
        };
        Self {
            inner: pad(0x36),
            outer: pad(0x5c),
        }
    }

    fn of(&self, message: &[u8]) -> [u8; 32] {
        let finish = |state, text: &[u8]| {
            let mut block = [0; 64];
            let end = [0x80];
            for (to, from) in block.iter_mut().zip(text.iter().take(55).chain(&end)) {
                *to = *from;
            }
            let bits = (64 + text.len().min(55)) as u16 * 8;
            let [.., high, low] = &mut block;
            [*high, *low] = bits.to_be_bytes();
            to_bytes(compress(state, &block))
        };
        finish(self.outer, &finish(self.inner, message))
    }

    /// HKDF-Expand-Label (RFC 8446, section 7.1) for one block of output.
    fn expand<const N: usize>(&self, label: &[u8]) -> [u8; N] {
        let mut info = [0u8; 48];
        let mut len = 0;
        let head = [0, N as u8, label.len() as u8 + 6];
        // An empty context, and the number of the block.
        for (to, from) in info
            .iter_mut()
            .zip(head.iter().chain(b"tls13 ").chain(label).chain(&[0, 1]))
        {
            *to = *from;
            len += 1;
        }
        let long = self.of(info.get(..len).unwrap_or(&[]));
        let mut out = [0; N];
        for (to, from) in out.iter_mut().zip(long) {
            *to = from;
        }
        out
    }
}

const fn times_two(b: u8) -> u8 {
    (b << 1) ^ (if b & 0x80 != 0 { 0x1b } else { 0 })
}

const SBOX: [u8; 256] = {
    let mut table = [0x63u8; 256];
    // p runs through all numbers but zero as powers of 3, and q is its inverse.
    let (mut p, mut q, mut n) = (1u8, 1u8, 0);
    while n < 255 {
        p ^= times_two(p);
        q ^= q << 1;
        q ^= q << 2;
        q ^= q << 4;
        if q & 0x80 != 0 {
            q ^= 0x09;
        }
        table[p as usize] =
            q ^ q.rotate_left(1) ^ q.rotate_left(2) ^ q.rotate_left(3) ^ q.rotate_left(4) ^ 0x63;
        n += 1;
    }
    table
};

/// SubBytes and MixColumns for the first byte of a column.
const MIX: [u32; 256] = {
    let mut table = [0; 256];
    let mut i = 0;
    while i < 256 {
        let s = SBOX[i];
        table[i] = u32::from_be_bytes([times_two(s), s, s, times_two(s) ^ s]);
        i += 1;
    }
    table
};

fn sub(word: u32, shift: u32) -> u8 {
    SBOX[usize::from((word >> shift) as u8)]
}

struct Aes([[u32; 4]; 11]);

impl Aes {
    fn new(key: &[u8; 16]) -> Self {
        let mut rounds = [[0; 4]; 11];
        let mut last = columns(*key);
        let mut constant = 1;
        for (i, round) in rounds.iter_mut().enumerate() {
            if i > 0 {
                let turned = last[3].rotate_left(8);
                last[0] ^= u32::from_be_bytes([
                    sub(turned, 24) ^ constant,
                    sub(turned, 16),
                    sub(turned, 8),
                    sub(turned, 0),
                ]);
                last[1] ^= last[0];
                last[2] ^= last[1];
                last[3] ^= last[2];
                constant = times_two(constant);
            }
            *round = last;
        }
        Self(rounds)
    }

    fn encrypt(&self, block: [u8; 16]) -> [u8; 16] {
        let mut s = columns(block);
        let add = |s: [u32; 4], k: &[u32; 4]| [s[0] ^ k[0], s[1] ^ k[1], s[2] ^ k[2], s[3] ^ k[3]];
        let mix = |word: u32, shift: u32| MIX[usize::from((word >> shift) as u8)].rotate_right(24 - shift);
        let [first, middle @ .., last] = &self.0;
        s = add(s, first);
        for key in middle {
            let one = |a: u32, b: u32, c: u32, d: u32| mix(a, 24) ^ mix(b, 16) ^ mix(c, 8) ^ mix(d, 0);
            s = [
                one(s[0], s[1], s[2], s[3]),
                one(s[1], s[2], s[3], s[0]),
                one(s[2], s[3], s[0], s[1]),
                one(s[3], s[0], s[1], s[2]),
            ];
            s = add(s, key);
        }
        let one = |a: u32, b: u32, c: u32, d: u32| {
            u32::from_be_bytes([sub(a, 24), sub(b, 16), sub(c, 8), sub(d, 0)])
        };
        let s = add(
            [
                one(s[0], s[1], s[2], s[3]),
                one(s[1], s[2], s[3], s[0]),
                one(s[2], s[3], s[0], s[1]),
                one(s[3], s[0], s[1], s[2]),
            ],
            last,
        );
        let mut out = [0; 16];
        for (to, from) in out.chunks_exact_mut(4).zip(s) {
            to.copy_from_slice(&from.to_be_bytes());
        }
        out
    }
}

fn columns(block: [u8; 16]) -> [u32; 4] {
    let n = u128::from_be_bytes(block);
    [(n >> 96) as u32, (n >> 64) as u32, (n >> 32) as u32, n as u32]
}

/// What the four bits that a shift pushes out of a number of GCM's field turn into.
const REDUCE: [u128; 16] = {
    let mut table = [0; 16];
    let mut i = 0;
    while i < 16 {
        let (mut v, mut n) = (i as u128, 0);
        while n < 4 {
            v = halve(v);
            n += 1;
        }
        table[i] = v;
        i += 1;
    }
    table
};

const fn halve(v: u128) -> u128 {
    (v >> 1) ^ (if v & 1 != 0 { 0xe1 << 120 } else { 0 })
}

struct Ghash {
    table: [u128; 16],
    sum: u128,
}

impl Ghash {
    fn new(h: [u8; 16]) -> Self {
        let mut table = [0; 16];
        let mut v = u128::from_be_bytes(h);
        for bit in [8, 4, 2, 1] {
            for (i, sum) in table.iter_mut().enumerate() {
                if i & bit != 0 {
                    *sum ^= v;
                }
            }
            v = halve(v);
        }
        Self { table, sum: 0 }
    }

    fn add(&mut self, block: u128) {
        let mut x = self.sum ^ block;
        let mut z = 0u128;
        for _ in 0..32 {
            z = (z >> 4) ^ REDUCE[(z & 15) as usize] ^ self.table[(x & 15) as usize];
            x >>= 4;
        }
        self.sum = z;
    }

    fn add_all(&mut self, data: &[u8]) {
        for part in data.chunks(16) {
            let mut block = [0; 16];
            for (to, from) in block.iter_mut().zip(part) {
                *to = *from;
            }
            self.add(u128::from_be_bytes(block));
        }
    }
}

/// The keys of one direction. `Plain`, so that it can be kept between packets.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct Keys {
    key: [u8; 16],
    header: [u8; 16],
    iv: [u8; 12],
}

fn whole_number(expected: u32, short: u32, size: usize) -> Option<u32> {
    let window = 1u64 << (size * 8);
    let expected = u64::from(expected);
    let mut full = (expected & !(window - 1)) | u64::from(short);
    if full + window / 2 <= expected {
        full += window;
    } else if full > expected + window / 2 && full >= window {
        full -= window;
    }
    u32::try_from(full).ok()
}

impl Keys {
    pub(crate) const EMPTY: Self = Self {
        key: [0; 16],
        header: [0; 16],
        iv: [0; 12],
    };

    /// `id`: the destination connection ID of the client's first packet.
    pub(crate) fn new(second_version: bool, id: &[u8], from_client: bool) -> Self {
        const SALT1: [u8; 20] = [
            0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
            0xcc, 0xbb, 0x7f, 0x0a,
        ];
        const SALT2: [u8; 20] = [
            0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
            0xf9, 0xbd, 0x2e, 0xd9,
        ];
        let label: [&[u8]; 3] = if second_version {
            [b"quicv2 key", b"quicv2 iv", b"quicv2 hp"]
        } else {
            [b"quic key", b"quic iv", b"quic hp"]
        };
        let start = Hmac::new(if second_version { &SALT2 } else { &SALT1 }).of(id);
        let side: [u8; 32] = Hmac::new(&start).expand(if from_client { b"client in" } else { b"server in" });
        let side = Hmac::new(&side);
        Self {
            key: side.expand(label[0]),
            iv: side.expand(label[1]),
            header: side.expand(label[2]),
        }
    }

    fn counter(&self, number: u32) -> [u8; 16] {
        let mut out = [0; 16];
        for (to, from) in out.iter_mut().zip(self.iv) {
            *to = from;
        }
        for (to, from) in out.iter_mut().skip(8).zip(number.to_be_bytes()) {
            *to ^= from;
        }
        out[15] = 1;
        out
    }

    fn mask(&self, sample: &[u8]) -> Option<[u8; 5]> {
        let block = Aes::new(&self.header).encrypt(sample.get(..16)?.try_into().ok()?);
        let [a, b, c, d, e, ..] = block;
        Some([a, b, c, d, e])
    }

    fn tag(aes: &Aes, head: [&[u8]; 3], secret: &[u8], counter: [u8; 16]) -> [u8; 16] {
        let mut sum = Ghash::new(aes.encrypt([0; 16]));
        // The parts of the header are one text.
        let mut block = [0u8; 16];
        let mut used = 0;
        for byte in head.iter().copied().flatten() {
            block[used & 15] = *byte;
            used += 1;
            if used & 15 == 0 {
                sum.add(u128::from_be_bytes(block));
                block = [0; 16];
            }
        }
        if used & 15 != 0 {
            sum.add(u128::from_be_bytes(block));
        }
        sum.add_all(secret);
        sum.add(((used as u128 * 8) << 64) | (secret.len() as u128 * 8));
        (sum.sum ^ u128::from_be_bytes(aes.encrypt(counter))).to_be_bytes()
    }

    fn cipher(aes: &Aes, mut counter: [u8; 16], text: &[u8], out: &mut [u8]) {
        for (n, (from, to)) in text.chunks(16).zip(out.chunks_mut(16)).enumerate() {
            let [.., a, b, c, d] = &mut counter;
            [*a, *b, *c, *d] = (n as u32 + 2).to_be_bytes();
            for ((to, from), key) in to.iter_mut().zip(from).zip(aes.encrypt(counter)) {
                *to = from ^ key;
            }
        }
    }

    /// `packet`: an Initial packet from its first byte to its last, `at`: where the packet number begins. The contents,
    /// which end up in `out`, or `None` if the packet was not made with these keys: a server ignores it too. A packet
    /// with more than `out` holds gives an empty text. `next`: one more than the highest packet number so far, which
    /// the few bytes of the number in the packet are completed with (RFC 9000, appendix A.3), and is changed. The server
    /// may not have had the packets before this one, so the number is also tried as it is.
    pub(crate) fn open<'a>(
        &self,
        packet: &[u8],
        at: usize,
        next: &mut u32,
        out: &'a mut [u8],
    ) -> Option<&'a [u8]> {
        let mask = self.mask(packet.get(at.checked_add(4)?..)?)?;
        let first = packet.first()? ^ (mask[0] & 0x0f);
        let size = usize::from(first & 3) + 1;
        let mut number = 0u32;
        let mut tail = [0u8; 4];
        for ((byte, key), keep) in packet.get(at..at + size)?.iter().zip(&mask[1..]).zip(&mut tail) {
            *keep = byte ^ key;
            number = number << 8 | u32::from(*keep);
        }
        let body = packet.get(at + size..)?;
        let (secret, tag) = body.split_at(body.len().checked_sub(16)?);
        let aes = Aes::new(&self.key);
        // The header as it was before its protection: first byte, the rest, packet number.
        let head = [&[first][..], packet.get(1..at)?, tail.get(..size)?];
        let whole = whole_number(*next, number, size);
        let mut numbers = [whole, (whole != Some(number)).then_some(number)]
            .into_iter()
            .flatten();
        let number = numbers.find(|n| Self::tag(&aes, head, secret, self.counter(*n)) == *tag)?;
        let counter = self.counter(number);
        *next = (*next).max(number.saturating_add(1));
        let out = out.get_mut(..secret.len()).unwrap_or(&mut []);
        Self::cipher(&aes, counter, secret, out);
        Some(out)
    }

    /// The reverse. `packet` holds a header whose last four bytes are the packet number, then the text, then 16 bytes
    /// of room. The number in `packet` and the length in the header must be right.
    pub(crate) fn seal(&self, packet: &mut [u8], at: usize) -> Option<()> {
        let number = u32::from_be_bytes(packet.get(at..at + 4)?.try_into().ok()?);
        let aes = Aes::new(&self.key);
        let counter = self.counter(number);
        let mut text = [0u8; 1200];
        let end = packet.len().checked_sub(16)?;
        let text = text.get_mut(..end.checked_sub(at + 4)?)?;
        text.copy_from_slice(packet.get(at + 4..end)?);
        Self::cipher(&aes, counter, text, packet.get_mut(at + 4..end)?);
        let tag = Self::tag(
            &aes,
            [packet.get(..at + 4)?, &[], &[]],
            packet.get(at + 4..end)?,
            counter,
        );
        packet.get_mut(end..)?.copy_from_slice(&tag);
        let mask = self.mask(packet.get(at + 4..)?)?;
        *packet.first_mut()? ^= mask[0] & 0x0f;
        for (byte, key) in packet.get_mut(at..at + 4)?.iter_mut().zip(&mask[1..]) {
            *byte ^= key;
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex<const N: usize>(text: &str) -> [u8; N] {
        let mut out = [0; N];
        for (i, to) in out.iter_mut().enumerate() {
            *to = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn aes_of_fips_197() {
        let aes = Aes::new(&hex("000102030405060708090a0b0c0d0e0f"));
        assert_eq!(
            aes.encrypt(hex("00112233445566778899aabbccddeeff")),
            hex("69c4e0d86a7b0430d8cdb78070b4c55a")
        );
    }

    #[test]
    fn hmac_of_rfc_4231() {
        assert_eq!(
            Hmac::new(b"Jefe").of(b"what do ya want for nothing?"),
            hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
        );
    }

    #[test]
    fn gcm_of_nist() {
        // Test case 4 of the GCM specification.
        let aes = Aes::new(&hex("feffe9928665731c6d6a8f9467308308"));
        let secret: [u8; 60] = hex(concat!(
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e",
            "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"
        ));
        let head: [u8; 20] = hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let counter = hex("cafebabefacedbaddecaf88800000001");
        assert_eq!(
            Keys::tag(&aes, [&head[..7], &head[7..], &[]], &secret, counter),
            hex("5bc94fbc3221a5db94fae95ae7121a47")
        );
    }

    /// RFC 9001, appendix A.1, and RFC 9369, appendix A.1
    #[test]
    fn keys_of_the_rfcs() {
        let id: [u8; 8] = hex("8394c8f03e515708");
        let client = Keys::new(false, &id, true);
        assert_eq!(client.key, hex("1f369613dd76d5467730efcbe3b1a22d"));
        assert_eq!(client.iv, hex("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(client.header, hex("9f50449e04a0e810283a1e9933adedd2"));
        let server = Keys::new(false, &id, false);
        assert_eq!(server.key, hex("cf3a5331653c364c88f0f379b6067e37"));
        assert_eq!(server.header, hex("c206b8d9b9f0f37644430b490eeaa314"));
        let second = Keys::new(true, &id, true);
        assert_eq!(second.key, hex("8b1a0bc121284290a29e0971b5cd045d"));
        assert_eq!(second.iv, hex("91f73e2351d8fa91660e909f"));
        assert_eq!(second.header, hex("45b95e15235d6f45a6b19cbcb0294ba9"));
    }

    #[test]
    fn short_packet_numbers() {
        assert_eq!(whole_number(0, 200, 1), Some(200));
        assert_eq!(whole_number(201, 44, 1), Some(300));
        assert_eq!(whole_number(301, 254, 1), Some(254));
        assert_eq!(whole_number(0xa82f_30eb, 0x9b32, 2), Some(0xa82f_9b32)); // RFC 9000, appendix A.3
        assert_eq!(whole_number(u32::MAX, 0, 1), None);
        assert_eq!(whole_number(7, u32::MAX, 4), Some(u32::MAX));
    }

    #[test]
    fn what_is_sealed_can_be_opened_and_a_change_is_seen() {
        let keys = Keys::new(false, b"12345678", false);
        let mut packet = [7u8; 90];
        packet[0] = 0xc3;
        keys.seal(&mut packet, 20).unwrap();
        let mut out = [0; 100];
        assert_eq!(keys.open(&packet, 20, &mut 0, &mut out).unwrap(), &[7; 50]);
        for i in 0..90 {
            packet[i] ^= 1;
            assert!(keys.open(&packet, 20, &mut 0, &mut out).is_none(), "{i}");
            packet[i] ^= 1;
        }
        assert_eq!(
            keys.open(&packet, 20, &mut 0, &mut out[..3]).unwrap(),
            &[] as &[u8]
        );
    }
}
