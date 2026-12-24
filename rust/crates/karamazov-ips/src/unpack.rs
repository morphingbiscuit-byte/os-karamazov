//! Unpacks bodies of requests that are sent with gzip or deflate (RFC 1950 to 1952), a piece at a time.

/// How far back a repetition may point.
const WINDOW: usize = 32 * 1024;
/// About as much is unpacked in one step.
const STEP: usize = 2 * 1024;
const MAX_BITS: usize = 15;
const LENGTHS: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195,
    227, 258,
];
const LENGTH_BITS: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DISTANCES: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073,
    4097, 6145, 8193, 12289, 16385, 24577,
];
const DISTANCE_BITS: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
];
/// The order in which the lengths of the length codes are sent.
const ORDER: [u8; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

/// The codes of one alphabet: how many there are of each length, and the symbols in order.
#[derive(Clone, Debug, Default)]
struct Codes {
    count: [u16; MAX_BITS + 1],
    symbols: Vec<u16>,
}

impl Codes {
    /// None if more codes are asked for than fit. Too few are fine: a code that is missing is an error when it is used.
    fn new(lengths: &[u8]) -> Option<Codes> {
        let mut count = [0u16; MAX_BITS + 1];
        for &l in lengths {
            count[usize::from(l)] += 1;
        }
        count[0] = 0;
        let mut left = 1i32;
        for n in &count[1..] {
            left = left * 2 - i32::from(*n);
            if left < 0 {
                return None;
            }
        }
        // Where the symbols of each length begin.
        let mut place = [0usize; MAX_BITS + 2];
        for bits in 1..=MAX_BITS {
            place[bits + 1] = place[bits] + usize::from(count[bits]);
        }
        let mut symbols = vec![0u16; place[MAX_BITS + 1]];
        for (symbol, &bits) in (0u16..).zip(lengths) {
            if bits != 0 {
                symbols[place[usize::from(bits)]] = symbol;
                place[usize::from(bits)] += 1;
            }
        }
        Some(Codes { count, symbols })
    }
}

/// How far the search for a code has come. It goes on when more bits arrive.
#[derive(Clone, Copy, Debug, Default)]
struct Walk {
    code: i32,
    first: i32,
    index: i32,
    bits: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// The first two bytes tell which of the formats it is.
    Start,
    /// The rest of the fixed part of a gzip header: so many bytes are over.
    Gzip(u8),
    ExtraLength,
    Extra(u32),
    /// Text up to a zero: the name, then the comment.
    Name,
    Comment,
    HeadCheck,
    Block,
    StoredLength,
    Stored(u32),
    Counts,
    /// So many lengths of length codes are known.
    CodeLengths(usize),
    Lengths,
    Repeat(u8),
    Symbol,
    Length(usize),
    Distance(usize),
    DistanceBits(usize, usize),
    /// The check sum behind gzip data: so many bytes are over. Another packed part may follow.
    Check(u8),
    End,
}

enum Stop {
    /// More data is needed.
    Wait,
    /// This is no valid data, or it is over.
    End,
}

#[derive(Clone, Debug)]
pub struct Unpacker {
    state: State,
    gzip: bool,
    flags: u8,
    last: bool,
    bits: u32,
    held: u32,
    walk: Walk,
    /// The number of literal codes, distance codes and length codes of a block.
    counts: [usize; 3],
    lengths: Vec<u8>,
    literals: Codes,
    distances: Codes,
    /// The last output, in a ring once it is full.
    window: Vec<u8>,
    at: usize,
    /// The work that was done since this was last set to zero: about one for each byte.
    pub work: usize,
}

/// What a table of codes costs in the same measure.
const TABLE: usize = 128;

struct Input<'a> {
    data: &'a [u8],
    at: usize,
}

impl Default for Unpacker {
    fn default() -> Unpacker {
        Unpacker {
            state: State::Start,
            gzip: false,
            flags: 0,
            last: false,
            bits: 0,
            held: 0,
            walk: Walk::default(),
            counts: [0; 3],
            lengths: Vec::new(),
            literals: Codes::default(),
            distances: Codes::default(),
            window: Vec::new(),
            at: 0,
            work: 0,
        }
    }
}

impl Unpacker {
    /// Memory in use.
    pub fn bytes(&self) -> usize {
        std::mem::size_of::<Unpacker>()
            + self.window.capacity()
            + self.lengths.capacity()
            + 2 * (self.literals.symbols.capacity() + self.distances.symbols.capacity())
    }

    /// Whether nothing more can come, because the data is over or not valid.
    pub fn is_over(&self) -> bool {
        self.state == State::End
    }

    /// Adds some of what `data` contains to `out`, and returns how much of `data` was used up. When all of it was,
    /// `out` has everything that can be known so far.
    pub fn read(&mut self, data: &[u8], out: &mut Vec<u8>) -> usize {
        let mut input = Input { data, at: 0 };
        let (before, full) = (out.len(), out.len() + STEP);
        while self.state != State::End && (out.len() < full || input.at == data.len()) {
            match self.step(&mut input, out, full) {
                Ok(()) => {}
                Err(Stop::Wait) => break,
                Err(Stop::End) => {
                    *self = Unpacker {
                        state: State::End,
                        work: self.work,
                        ..Unpacker::default()
                    }
                }
            }
        }
        self.work += out.len() - before + input.at;
        if self.state == State::End {
            data.len()
        } else {
            input.at
        }
    }

    /// Takes no byte before it is needed, so fewer than eight bits are left when the input is over.
    fn take(&mut self, input: &mut Input, n: u32) -> Result<u32, Stop> {
        while self.held < n {
            let byte = *input.data.get(input.at).ok_or(Stop::Wait)?;
            input.at += 1;
            self.bits |= u32::from(byte) << self.held;
            self.held += 8;
        }
        let value = self.bits & ((1 << n) - 1);
        self.bits >>= n;
        self.held -= n;
        Ok(value)
    }

    fn symbol(&mut self, input: &mut Input, distance: bool) -> Result<usize, Stop> {
        loop {
            let bit = self.take(input, 1)? as i32;
            let codes = if distance { &self.distances } else { &self.literals };
            let w = &mut self.walk;
            w.bits += 1;
            let Some(&count) = codes.count.get(w.bits) else {
                return Err(Stop::End);
            };
            let count = i32::from(count);
            w.code |= bit;
            if w.code - count < w.first {
                let at = (w.index + w.code - w.first) as usize;
                *w = Walk::default();
                return codes.symbols.get(at).map(|&s| usize::from(s)).ok_or(Stop::End);
            }
            w.index += count;
            w.first = (w.first + count) << 1;
            w.code <<= 1;
        }
    }

    fn put(&mut self, byte: u8, out: &mut Vec<u8>) {
        if self.window.len() < WINDOW {
            self.window.push(byte);
        } else {
            self.window[self.at] = byte;
            self.at = (self.at + 1) % WINDOW;
        }
        out.push(byte);
    }

    /// The next part of the gzip header that the flags name.
    fn header(&mut self, done: u8) {
        self.state = match () {
            () if done < 1 && self.flags & 4 != 0 => State::ExtraLength,
            () if done < 2 && self.flags & 8 != 0 => State::Name,
            () if done < 3 && self.flags & 16 != 0 => State::Comment,
            () if done < 4 && self.flags & 2 != 0 => State::HeadCheck,
            () => State::Block,
        };
    }

    fn block_ends(&mut self) {
        self.state = match (self.last, self.gzip) {
            (false, _) => State::Block,
            (true, true) => {
                (self.bits, self.held) = (0, 0);
                State::Check(0)
            }
            (true, false) => State::End,
        };
    }

    #[allow(clippy::too_many_lines)]
    fn step(&mut self, input: &mut Input, out: &mut Vec<u8>, full: usize) -> Result<(), Stop> {
        match self.state {
            State::Start => {
                let two = self.take(input, 16)?;
                let (a, b) = (two & 255, two >> 8);
                self.state = if (a, b) == (0x1f, 0x8b) {
                    self.gzip = true;
                    State::Gzip(2)
                } else if self.gzip {
                    // What follows packed data and is none does not belong to it.
                    State::End
                } else if a & 15 == 8 && (a << 8 | b) % 31 == 0 {
                    if b & 32 != 0 {
                        return Err(Stop::End);
                    }
                    State::Block
                } else {
                    // Some senders leave the header out.
                    (self.bits, self.held) = (two, 16);
                    State::Block
                };
            }
            State::Gzip(n) => {
                let byte = self.take(input, 8)? as u8;
                match n {
                    2 if byte != 8 => return Err(Stop::End),
                    3 => self.flags = byte,
                    _ => {}
                }
                self.state = State::Gzip(n + 1);
                if n == 9 {
                    self.header(0);
                }
            }
            State::ExtraLength => self.state = State::Extra(self.take(input, 16)?),
            State::Extra(0) => self.header(1),
            State::Extra(n) => {
                self.take(input, 8)?;
                self.state = State::Extra(n - 1);
            }
            State::Name => {
                if self.take(input, 8)? == 0 {
                    self.header(2);
                }
            }
            State::Comment => {
                if self.take(input, 8)? == 0 {
                    self.header(3);
                }
            }
            State::HeadCheck => {
                self.take(input, 16)?;
                self.header(4);
            }
            State::Block => {
                let head = self.take(input, 3)?;
                self.last = head & 1 != 0;
                self.work += TABLE;
                match head >> 1 {
                    0 => {
                        let rest = self.held % 8;
                        self.bits >>= rest;
                        self.held -= rest;
                        self.state = State::StoredLength;
                    }
                    1 => {
                        let mut lengths = [8u8; 288];
                        lengths[144..256].fill(9);
                        lengths[256..280].fill(7);
                        self.literals = Codes::new(&lengths).ok_or(Stop::End)?;
                        self.distances = Codes::new(&[5; 30]).ok_or(Stop::End)?;
                        self.state = State::Symbol;
                    }
                    2 => self.state = State::Counts,
                    _ => return Err(Stop::End),
                }
            }
            State::StoredLength => {
                // Two numbers of 16 bits, the second one inverted. `counts` keeps the first one.
                if self.counts[0] == 0 {
                    self.counts[0] = self.take(input, 16)? as usize + 1;
                }
                let inverted = self.take(input, 16)?;
                let n = self.counts[0] as u32 - 1;
                self.counts[0] = 0;
                if n != !inverted & 0xffff {
                    return Err(Stop::End);
                }
                self.state = State::Stored(n);
            }
            State::Stored(0) => self.block_ends(),
            State::Stored(n) => {
                let byte = self.take(input, 8)? as u8;
                self.put(byte, out);
                self.state = State::Stored(n - 1);
            }
            State::Counts => {
                let n = self.take(input, 14)? as usize;
                self.counts = [(n & 31) + 257, (n >> 5 & 31) + 1, (n >> 10) + 4];
                if self.counts[0] > 286 || self.counts[1] > 30 {
                    return Err(Stop::End);
                }
                self.lengths = vec![0; 19];
                self.state = State::CodeLengths(0);
            }
            State::CodeLengths(n) if n == self.counts[2] => {
                self.literals = Codes::new(&self.lengths).ok_or(Stop::End)?;
                self.lengths = Vec::with_capacity(self.counts[0] + self.counts[1]);
                self.state = State::Lengths;
            }
            State::CodeLengths(n) => {
                self.lengths[usize::from(ORDER[n])] = self.take(input, 3)? as u8;
                self.state = State::CodeLengths(n + 1);
            }
            State::Lengths if self.lengths.len() == self.counts[0] + self.counts[1] => {
                let (literals, distances) = self.lengths.split_at(self.counts[0]);
                let both = Codes::new(literals).zip(Codes::new(distances));
                (self.literals, self.distances) = both.ok_or(Stop::End)?;
                self.lengths = Vec::new();
                self.counts = [0; 3];
                self.state = State::Symbol;
            }
            State::Lengths => match self.symbol(input, false)? {
                n @ 0..=15 => self.lengths.push(n as u8),
                n => self.state = State::Repeat(n as u8),
            },
            State::Repeat(kind) => {
                let (bits, least) = [(2, 3), (3, 3), (7, 11)][usize::from(kind - 16)];
                let n = self.take(input, bits)? as usize + least;
                let value = if kind == 16 {
                    *self.lengths.last().ok_or(Stop::End)?
                } else {
                    0
                };
                if self.lengths.len() + n > self.counts[0] + self.counts[1] {
                    return Err(Stop::End);
                }
                self.lengths.resize(self.lengths.len() + n, value);
                self.state = State::Lengths;
            }
            // Many symbols in one go, because this is where the time goes.
            State::Symbol => loop {
                match self.symbol(input, false)? {
                    n @ 0..=255 => self.put(n as u8, out),
                    256 => {
                        self.block_ends();
                        break;
                    }
                    n => {
                        if n - 257 >= LENGTHS.len() {
                            return Err(Stop::End);
                        }
                        self.state = State::Length(n - 257);
                        break;
                    }
                }
                if out.len() >= full {
                    break;
                }
            },
            State::Length(n) => {
                let length = usize::from(LENGTHS[n]) + self.take(input, u32::from(LENGTH_BITS[n]))? as usize;
                self.state = State::Distance(length);
            }
            State::Distance(length) => {
                let n = self.symbol(input, true)?;
                if n >= DISTANCES.len() {
                    return Err(Stop::End);
                }
                self.state = State::DistanceBits(length, n);
            }
            State::DistanceBits(length, n) => {
                let distance =
                    usize::from(DISTANCES[n]) + self.take(input, u32::from(DISTANCE_BITS[n]))? as usize;
                if distance > self.window.len() {
                    return Err(Stop::End);
                }
                let mut from = (self.at + self.window.len() - distance) % self.window.len();
                if self.window.len() < WINDOW {
                    from = self.window.len() - distance;
                }
                for _ in 0..length {
                    let byte = self.window[from];
                    self.put(byte, out);
                    from = (from + 1) % WINDOW;
                }
                self.state = State::Symbol;
            }
            State::Check(8) => {
                *self = Unpacker {
                    gzip: true,
                    work: self.work,
                    ..Unpacker::default()
                }
            }
            State::Check(n) => {
                self.take(input, 8)?;
                self.state = State::Check(n + 1);
            }
            State::End => return Err(Stop::End),
        }
        Ok(())
    }
}
