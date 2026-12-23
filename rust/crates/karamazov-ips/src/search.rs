//! Finds which rules are worth testing: one look at every byte, for all rules at once.
//!
//! Each rule names one content. Four neighbouring bytes of it (two for a short one) are its mark. A bit field of 8 KiB
//! says for every place in the traffic if any mark can begin there, so most bytes cost one look at the processor's
//! nearest memory. The size grows by a few bytes for each rule, not with the length of the contents.

use crate::rules::{Buffer, Rule, BUFFERS};

/// Text that is in nearly every request or answer; marks are chosen elsewhere if possible.
const COMMON: &str = "get / http/1.1\r\nhost: www.example.com\r\nuser-agent: mozilla/5.0 (windows nt 10.0; win64; x64) \
applewebkit/537.36 (khtml, like gecko) chrome/120.0.0.0 safari/537.36\r\naccept: text/html,application/xhtml+xml,\
application/json,*/*;q=0.8\r\naccept-language: en-us\r\naccept-encoding: gzip, deflate, br\r\nconnection: keep-alive\r\n\
content-type: application/x-www-form-urlencoded\r\ncontent-length: 100\r\nreferer: https://\r\ncookie: session\r\n\
post http/1.0 200 ok\r\nserver: nginx\r\ndate: gmt\r\nindex.php index.html .php? .cgi? cgi-bin/ <?xml version=\"1.0\"";

const NONE: u32 = u32::MAX;

fn spread(v: u32) -> usize {
    (v.wrapping_mul(0x9e37_79b1) >> 16) as usize
}

#[derive(Clone, Copy, Debug)]
struct Mark {
    value: u32,
    rule: u32,
    /// Where the mark lies in the content.
    at: u16,
    next: u32,
}

#[derive(Clone, Debug, Default)]
struct Table {
    bits: Vec<u64>,
    heads: Vec<u32>,
    marks: Vec<Mark>,
    /// Bytes of a mark: 4 or 2.
    width: usize,
}

impl Table {
    fn build(mut marks: Vec<Mark>, width: usize) -> Table {
        if marks.is_empty() {
            return Table::default();
        }
        let size = (marks.len() * 2).next_power_of_two();
        let (mut bits, mut heads) = (vec![0u64; 1024], vec![NONE; size]);
        for (i, m) in marks.iter_mut().enumerate() {
            let s = spread(m.value);
            bits[s >> 6] |= 1 << (s & 63);
            m.next = std::mem::replace(&mut heads[s & (size - 1)], i as u32);
        }
        marks.shrink_to_fit();
        Table {
            bits,
            heads,
            marks,
            width,
        }
    }

    #[inline]
    fn scan(&self, data: &[u8], from: usize, mut hit: impl FnMut(u32, usize)) {
        if self.marks.is_empty() {
            return;
        }
        let mask = if self.width == 4 { u32::MAX } else { 0xffff };
        let mut value = 0u32;
        for &b in &data[from.saturating_sub(self.width - 1)..from] {
            value = value << 8 | u32::from(b.to_ascii_lowercase());
        }
        for (i, &b) in data.iter().enumerate().skip(from) {
            value = value << 8 | u32::from(b.to_ascii_lowercase());
            let v = value & mask;
            let s = spread(v);
            if self.bits[s >> 6] >> (s & 63) & 1 == 0 || i + 1 < self.width {
                continue;
            }
            let mut at = self.heads[s & (self.heads.len() - 1)];
            while at != NONE {
                let m = self.marks[at as usize];
                if m.value == v {
                    if let Some(start) = (i + 1 - self.width).checked_sub(usize::from(m.at)) {
                        hit(m.rule, start);
                    }
                }
                at = m.next;
            }
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Search {
    tables: Vec<[Table; 2]>,
    longest: [usize; BUFFERS],
}

impl Search {
    pub fn new(rules: &[Rule]) -> Search {
        let common: std::collections::HashSet<&[u8]> = COMMON.as_bytes().windows(4).collect();
        let mut used: std::collections::HashMap<(Buffer, u32), u32> = std::collections::HashMap::new();
        let mut marks: Vec<[Vec<Mark>; 2]> = vec![Default::default(); BUFFERS];
        let mut longest = [0; BUFFERS];
        for (i, rule) in rules.iter().enumerate() {
            let (buffer, bytes) = (rule.key.0, rule.key_content().bytes.to_ascii_lowercase());
            let width = if bytes.len() >= 4 { 4 } else { 2 };
            let value = |w: &[u8]| w.iter().fold(0u32, |v, &b| v << 8 | u32::from(b));
            let Some((at, best)) = bytes.windows(width).enumerate().min_by_key(|(_, w)| {
                let same = w.iter().all(|b| b == &w[0]);
                (
                    common.contains(w) || same,
                    used.get(&(buffer, value(w))).copied().unwrap_or(0),
                )
            }) else {
                continue;
            };
            let v = value(best);
            *used.entry((buffer, v)).or_default() += 1;
            marks[buffer as usize][usize::from(width == 2)].push(Mark {
                value: v,
                rule: i as u32,
                at: at as u16,
                next: NONE,
            });
            longest[buffer as usize] = longest[buffer as usize].max(bytes.len());
        }
        let tables = marks
            .into_iter()
            .map(|[a, b]| [Table::build(a, 4), Table::build(b, 2)])
            .collect();
        Search { tables, longest }
    }

    /// Longest content looked for in this buffer: so much of the old data has to be there when new data is searched.
    pub fn longest(&self, buffer: Buffer) -> usize {
        self.longest[buffer as usize]
    }

    pub fn wants(&self, buffer: Buffer) -> bool {
        self.longest[buffer as usize] > 0
    }

    /// Calls `found` with each rule whose content ends in `data` after `from`.
    pub fn scan(&self, rules: &[Rule], buffer: Buffer, data: &[u8], from: usize, mut found: impl FnMut(u32)) {
        let Some(tables) = self.tables.get(buffer as usize) else {
            return;
        };
        // A mark can lie in the old data while its content ends in the new.
        let from = from
            .saturating_sub(self.longest[buffer as usize].saturating_sub(1))
            .min(data.len());
        for t in tables {
            t.scan(data, from, |rule, start| {
                let c = rules[rule as usize].key_content();
                if let Some(there) = data.get(start..start + c.bytes.len()) {
                    if if c.nocase {
                        there.eq_ignore_ascii_case(&c.bytes)
                    } else {
                        there == c.bytes
                    } {
                        found(rule);
                    }
                }
            });
        }
    }

    pub fn bytes(&self) -> usize {
        let one =
            |t: &Table| t.bits.len() * 8 + t.heads.len() * 4 + t.marks.len() * std::mem::size_of::<Mark>();
        self.tables.iter().flatten().map(one).sum()
    }
}
