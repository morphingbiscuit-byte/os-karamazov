//! A small regular expression matcher for bytes. It follows all possibilities at once, so its time grows with the
//! length of the text times the size of the expression and never explodes, whatever text an attacker sends.
//!
//! Not supported, and refused when the rule is read: back references, look-around, atomic and possessive groups.

use std::cell::RefCell;

/// Most instructions of one expression, after counted repetitions are written out.
const MAX_PROGRAM: usize = 1500;
const MAX_REPEAT: u32 = 65_000;
const MAX_DEPTH: u32 = 40;

type Set = [u64; 4];

#[derive(Clone, Debug)]
enum Node {
    Empty,
    Byte(Box<Set>),
    Start,
    LineStart,
    End { newline: bool },
    LineEnd,
    Word(bool),
    Cat(Vec<Node>),
    Alt(Vec<Node>),
    Repeat(Box<Node>, u32, Option<u32>),
}

#[derive(Clone, Copy, Debug)]
enum Op {
    Byte(u16),
    /// Up to so many bytes of a set.
    UpTo(u16, u32),
    Split(u32, u32),
    Jump(u32),
    Start,
    LineStart,
    End {
        newline: bool,
    },
    LineEnd,
    Word(bool),
    Match,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Flags {
    pub nocase: bool,
    pub dot_newline: bool,
    pub multiline: bool,
}

#[derive(Clone, Debug)]
pub struct Regex {
    ops: Vec<Op>,
    sets: Vec<Set>,
    /// Bytes a match can begin with; `None` if it can also be empty or begins with a condition.
    first: Option<Set>,
}

fn has(set: &Set, b: u8) -> bool {
    set[usize::from(b >> 6)] >> (b & 63) & 1 == 1
}

fn add(set: &mut Set, b: u8) {
    set[usize::from(b >> 6)] |= 1 << (b & 63);
}

fn invert(set: &mut Set) {
    for w in set {
        *w = !*w;
    }
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn class(which: u8) -> Option<Set> {
    let mut set = [0; 4];
    for b in 0..=255u8 {
        let inside = match which.to_ascii_lowercase() {
            b'd' => b.is_ascii_digit(),
            b'w' => is_word(b),
            b's' => matches!(b, b' ' | 9..=13),
            b'h' => matches!(b, b' ' | 9),
            b'v' => matches!(b, 10..=13),
            _ => return None,
        };
        if inside != which.is_ascii_uppercase() {
            add(&mut set, b);
        }
    }
    Some(set)
}

struct Parser<'a> {
    text: &'a [u8],
    at: usize,
    flags: Flags,
    depth: u32,
}

type Parsed<T> = Result<T, &'static str>;

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.get(self.at).copied()
    }

    fn take(&mut self) -> Parsed<u8> {
        let b = self.peek().ok_or("the expression ends too early")?;
        self.at += 1;
        Ok(b)
    }

    fn eat(&mut self, what: &[u8]) -> bool {
        let yes = self.text[self.at..].starts_with(what);
        if yes {
            self.at += what.len();
        }
        yes
    }

    fn alternatives(&mut self) -> Parsed<Node> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err("groups are nested too deeply");
        }
        let mut all = vec![self.sequence()?];
        while self.eat(b"|") {
            all.push(self.sequence()?);
        }
        self.depth -= 1;
        Ok(if all.len() == 1 {
            all.remove(0)
        } else {
            Node::Alt(all)
        })
    }

    fn sequence(&mut self) -> Parsed<Node> {
        let mut all = Vec::new();
        while let Some(b) = self.peek() {
            if b == b'|' || b == b')' {
                break;
            }
            let item = self.item()?;
            all.push(self.repeated(item)?);
        }
        Ok(Node::Cat(all))
    }

    fn repeated(&mut self, item: Node) -> Parsed<Node> {
        let (min, max) = match self.peek() {
            Some(b'*') => (0, None),
            Some(b'+') => (1, None),
            Some(b'?') => (0, Some(1)),
            Some(b'{') => match self.counts() {
                Some(c) => c,
                None => return Ok(item), // a brace that counts nothing is an ordinary character
            },
            _ => return Ok(item),
        };
        self.at += 1;
        if self.eat(b"+") {
            return Err("possessive repetition");
        }
        self.eat(b"?"); // whether as few or as many as possible does not change if there is a match
        if matches!(self.peek(), Some(b'*' | b'+')) {
            return Err("a repetition of a repetition");
        }
        if min > MAX_REPEAT || max.is_some_and(|m| m > MAX_REPEAT || m < min) {
            return Err("too many repetitions");
        }
        Ok(Node::Repeat(Box::new(item), min, max))
    }

    /// Reads `{2}`, `{2,}` or `{2,5}` and stays on the closing brace.
    fn counts(&mut self) -> Option<(u32, Option<u32>)> {
        let rest = &self.text[self.at + 1..];
        let end = rest.iter().take(12).position(|&b| b == b'}')?;
        let inner = std::str::from_utf8(&rest[..end]).ok()?;
        let number = |s: &str| {
            if s.bytes().all(|b| b.is_ascii_digit()) {
                s.parse::<u32>().ok()
            } else {
                None
            }
        };
        let counts = match inner.split_once(',') {
            None => (number(inner)?, Some(number(inner)?)),
            Some((min, "")) => (number(min)?, None),
            Some((min, max)) => (number(min)?, Some(number(max)?)),
        };
        self.at += end + 1;
        Some(counts)
    }

    fn one(&self, b: u8) -> Node {
        let mut set = [0; 4];
        add(&mut set, b);
        self.set(set)
    }

    fn set(&self, mut set: Set) -> Node {
        if self.flags.nocase {
            for b in b'a'..=b'z' {
                if has(&set, b) || has(&set, b - 32) {
                    add(&mut set, b);
                    add(&mut set, b - 32);
                }
            }
        }
        Node::Byte(Box::new(set))
    }

    fn item(&mut self) -> Parsed<Node> {
        Ok(match self.take()? {
            b'(' => return self.group(),
            b'[' => return self.brackets(),
            b'.' => {
                let mut set = [0; 4];
                if !self.flags.dot_newline {
                    add(&mut set, b'\n');
                }
                invert(&mut set);
                self.set(set)
            }
            b'^' if self.flags.multiline => Node::LineStart,
            b'^' => Node::Start,
            b'$' if self.flags.multiline => Node::LineEnd,
            b'$' => Node::End { newline: true },
            b'*' | b'+' | b'?' => return Err("nothing to repeat"),
            b'\\' => match self.take()? {
                b'b' => Node::Word(true),
                b'B' => Node::Word(false),
                b'A' => Node::Start,
                b'z' => Node::End { newline: false },
                b'Z' => Node::End { newline: true },
                c => match class(c) {
                    Some(set) => self.set(set),
                    None => {
                        let b = self.escaped(c)?;
                        self.one(b)
                    }
                },
            },
            b => self.one(b),
        })
    }

    fn escaped(&mut self, c: u8) -> Parsed<u8> {
        Ok(match c {
            b'x' => {
                let mut value = 0;
                for _ in 0..2 {
                    match self.peek().and_then(|d| (d as char).to_digit(16)) {
                        Some(d) => value = value * 16 + d as u8,
                        None => break,
                    }
                    self.at += 1;
                }
                value
            }
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'f' => 12,
            b'e' => 27,
            b'a' => 7,
            b'0' => 0,
            c if c.is_ascii_alphanumeric() => return Err("an escape that is not supported"),
            c => c,
        })
    }

    fn group(&mut self) -> Parsed<Node> {
        let before = self.flags;
        if self.eat(b"?") && !self.eat(b":") {
            if self.eat(b"P<")
                || (self.peek() == Some(b'<') && !matches!(self.text.get(self.at + 1), Some(b'=' | b'!')))
            {
                while self.take()? != b'>' {}
            } else {
                let mut on = true;
                loop {
                    match self.take()? {
                        b'-' => on = false,
                        b'i' => self.flags.nocase = on,
                        b's' => self.flags.dot_newline = on,
                        b'm' => self.flags.multiline = on,
                        b':' => break,
                        b')' => return Ok(Node::Empty), // holds until the group around it ends
                        _ => return Err("look-around or another group that is not supported"),
                    }
                }
            }
        }
        if self.peek() == Some(b'*') {
            return Err("a control verb");
        }
        let inside = self.alternatives()?;
        if !self.eat(b")") {
            return Err("a group is not closed");
        }
        self.flags = before;
        Ok(inside)
    }

    fn brackets(&mut self) -> Parsed<Node> {
        let mut set = [0; 4];
        let negated = self.eat(b"^");
        let mut start = true;
        loop {
            let b = self.take()?;
            if b == b']' && !start {
                break;
            }
            start = false;
            if b == b'[' && matches!(self.peek(), Some(b':' | b'.' | b'=')) {
                return Err("a named class");
            }
            let low = if b == b'\\' {
                let c = self.take()?;
                if let Some(more) = class(c) {
                    for (a, m) in set.iter_mut().zip(more) {
                        *a |= m;
                    }
                    continue;
                }
                if c == b'b' {
                    8
                } else {
                    self.escaped(c)?
                }
            } else {
                b
            };
            let mut high = low;
            if self.peek() == Some(b'-') && !matches!(self.text.get(self.at + 1), Some(b']') | None) {
                self.at += 1;
                high = self.take()?;
                if high == b'\\' {
                    let c = self.take()?;
                    if class(c).is_some() {
                        return Err("a range that ends in a class");
                    }
                    high = self.escaped(c)?;
                }
                if high < low {
                    return Err("a range that ends before it begins");
                }
            }
            for x in low..=high {
                add(&mut set, x);
            }
        }
        if self.flags.nocase {
            if let Node::Byte(both) = self.set(set) {
                set = *both;
            }
        }
        if negated {
            invert(&mut set);
        }
        Ok(Node::Byte(Box::new(set)))
    }
}

fn write(node: &Node, ops: &mut Vec<Op>, sets: &mut Vec<Set>) -> Parsed<()> {
    if ops.len() > MAX_PROGRAM {
        return Err("the expression is too large");
    }
    match node {
        Node::Empty => {}
        Node::Byte(set) => {
            let at = sets.iter().position(|s| s == set.as_ref()).unwrap_or_else(|| {
                sets.push(**set);
                sets.len() - 1
            });
            ops.push(Op::Byte(at as u16));
        }
        Node::Start => ops.push(Op::Start),
        Node::LineStart => ops.push(Op::LineStart),
        Node::End { newline } => ops.push(Op::End { newline: *newline }),
        Node::LineEnd => ops.push(Op::LineEnd),
        Node::Word(yes) => ops.push(Op::Word(*yes)),
        Node::Cat(all) => {
            for n in all {
                write(n, ops, sets)?;
            }
        }
        Node::Alt(all) => {
            let mut ends = Vec::new();
            for (i, n) in all.iter().enumerate() {
                if i + 1 == all.len() {
                    write(n, ops, sets)?;
                    break;
                }
                let split = ops.len();
                ops.push(Op::Match);
                write(n, ops, sets)?;
                ends.push(ops.len());
                ops.push(Op::Match);
                ops[split] = Op::Split(split as u32 + 1, ops.len() as u32);
            }
            let end = ops.len() as u32;
            for at in ends {
                ops[at] = Op::Jump(end);
            }
        }
        Node::Repeat(inner, min, max) => {
            for _ in 0..*min {
                write(inner, ops, sets)?;
            }
            match max {
                None => {
                    let split = ops.len();
                    ops.push(Op::Match);
                    write(inner, ops, sets)?;
                    ops.push(Op::Jump(split as u32));
                    ops[split] = Op::Split(split as u32 + 1, ops.len() as u32);
                }
                // The common case, up to so many bytes of one kind, is one operation with a counter.
                Some(max) if matches!(inner.as_ref(), Node::Byte(_)) && *max > *min => {
                    let at = ops.len();
                    write(inner, ops, sets)?;
                    if let Op::Byte(set) = ops[at] {
                        ops[at] = Op::UpTo(set, max - min);
                    }
                }
                Some(max) => {
                    let mut splits = Vec::new();
                    for _ in *min..*max {
                        splits.push(ops.len());
                        ops.push(Op::Match);
                        write(inner, ops, sets)?;
                    }
                    let end = ops.len() as u32;
                    for at in splits {
                        ops[at] = Op::Split(at as u32 + 1, end);
                    }
                }
            }
        }
    }
    Ok(())
}

/// The threads of one position: which instructions are waiting for a byte.
#[derive(Default)]
struct Threads {
    list: Vec<u32>,
    seen: Vec<u32>,
    /// For each counting operation, how many bytes it may still take. Of two ways to the same place the one that may
    /// take more can do all that the other can, so one number is enough.
    left: Vec<u32>,
    round: u32,
}

/// The tables of a search. They are kept from one to the next: making new ones would cost more than most searches.
#[derive(Default)]
struct Tables {
    now: Threads,
    then: Threads,
    stack: Vec<u32>,
}

impl Tables {
    /// Makes room for this many instructions and forgets what was seen before.
    fn prepare(&mut self, ops: usize, text: usize) {
        self.stack.clear();
        let round = self.now.round.max(self.then.round);
        // Each place of the text may take two rounds.
        let last = (round as usize).saturating_add(2 * text + 4);
        for t in [&mut self.now, &mut self.then] {
            t.list.clear();
            if last >= u32::MAX as usize {
                t.seen.fill(0);
            }
            if t.seen.len() < ops {
                t.seen.resize(ops, 0);
                t.left.resize(ops, 0);
            }
        }
        self.now.round = if last >= u32::MAX as usize { 1 } else { round + 1 };
    }
}

thread_local! {
    static TABLES: RefCell<Tables> = RefCell::default();
}

impl Regex {
    pub fn new(text: &[u8], flags: Flags) -> Result<Regex, &'static str> {
        let mut p = Parser {
            text,
            at: 0,
            flags,
            depth: 0,
        };
        let node = p.alternatives()?;
        if p.at != text.len() {
            return Err("a group is closed that was not opened");
        }
        let (mut ops, mut sets) = (Vec::new(), Vec::new());
        write(&node, &mut ops, &mut sets)?;
        ops.push(Op::Match);
        if ops.len() > MAX_PROGRAM {
            return Err("the expression is too large");
        }
        let mut regex = Regex {
            ops,
            sets,
            first: None,
        };
        regex.first = regex.first_bytes();
        regex.ops.shrink_to_fit();
        Ok(regex)
    }

    /// The bytes that a match can begin with, anywhere but at the start of the text. `None`: any, or none at all.
    fn first_bytes(&self) -> Option<Set> {
        let (mut set, mut todo, mut seen) = ([0; 4], vec![0u32], vec![false; self.ops.len()]);
        while let Some(at) = todo.pop() {
            if std::mem::replace(&mut seen[at as usize], true) {
                continue;
            }
            match self.ops[at as usize] {
                Op::Byte(s) | Op::UpTo(s, _) => {
                    if let Op::UpTo(..) = self.ops[at as usize] {
                        todo.push(at + 1);
                    }
                    for (a, b) in set.iter_mut().zip(self.sets[usize::from(s)]) {
                        *a |= b;
                    }
                }
                Op::Split(a, b) => todo.extend([a, b]),
                Op::Jump(a) => todo.push(a),
                Op::Start => {}
                Op::LineStart | Op::Word(_) => todo.push(at + 1),
                _ => return None,
            }
        }
        Some(set)
    }

    /// Follows everything that needs no byte. Returns whether the expression is complete at this position.
    fn follow(
        &self,
        start: u32,
        text: &[u8],
        pos: usize,
        t: &mut Threads,
        stack: &mut Vec<u32>,
        steps: &mut u32,
    ) -> bool {
        stack.push(start);
        while let Some(at) = stack.pop() {
            if let Op::UpTo(_, max) = self.ops[at as usize] {
                t.left[at as usize] = max;
            }
            if std::mem::replace(&mut t.seen[at as usize], t.round) == t.round {
                continue;
            }
            *steps = steps.saturating_sub(1);
            let before = pos.checked_sub(1).map(|i| text[i]);
            let next = text.get(pos).copied();
            let goes_on = match self.ops[at as usize] {
                Op::Match => return true,
                Op::Byte(_) => {
                    t.list.push(at);
                    false
                }
                Op::UpTo(..) => {
                    t.list.push(at);
                    true
                }
                Op::Jump(to) => {
                    stack.push(to);
                    false
                }
                Op::Split(a, b) => {
                    stack.extend([b, a]);
                    false
                }
                Op::Start => pos == 0,
                Op::LineStart => pos == 0 || before == Some(b'\n'),
                Op::End { newline } => {
                    next.is_none() || (newline && pos + 1 == text.len() && next == Some(b'\n'))
                }
                Op::LineEnd => next.is_none() || next == Some(b'\n'),
                Op::Word(yes) => (before.is_some_and(is_word) != next.is_some_and(is_word)) == yes,
            };
            if goes_on {
                stack.push(at + 1);
            }
        }
        false
    }

    /// Searches from `from` on and returns the end of the match that is complete first. `steps` is the work that may
    /// still be spent; without any left nothing is found.
    pub fn find_end(&self, text: &[u8], from: usize, steps: &mut u32) -> Option<usize> {
        // Preparing costs something too.
        *steps = steps.saturating_sub(16 + self.ops.len() as u32 / 2);
        if *steps == 0 {
            return None;
        }
        TABLES.with(|t| self.search(text, from, steps, &mut t.borrow_mut()))
    }

    fn search(&self, text: &[u8], from: usize, steps: &mut u32, tables: &mut Tables) -> Option<usize> {
        tables.prepare(self.ops.len(), text.len());
        let Tables { now, then, stack } = tables;
        // An expression that is bound to the start of the text has no place to begin behind it.
        let bound = self.first == Some([0; 4]);
        let mut pos = from;
        while pos <= text.len() {
            if let (true, true, Some(set)) = (now.list.is_empty(), pos > 0, &self.first) {
                if bound {
                    return None;
                }
                let skip = text[pos..].iter().position(|&b| has(set, b));
                *steps = steps.saturating_sub(skip.unwrap_or(text.len() - pos) as u32 / 4);
                let skip = skip?;
                if skip > 0 {
                    pos += skip;
                    now.round += 1; // what was seen before was seen at another place
                }
            }
            let byte = text.get(pos).copied();
            let may_begin = match &self.first {
                Some(set) if pos > 0 => byte.is_some_and(|b| has(set, b)),
                _ => true,
            };
            if may_begin && self.follow(0, text, pos, now, stack, steps) {
                return Some(pos);
            }
            let b = byte?;
            then.round = now.round + 1;
            then.list.clear();
            *steps = steps.saturating_sub(now.list.len() as u32 + 1);
            if *steps == 0 {
                return None;
            }
            for i in 0..now.list.len() {
                let at = now.list[i];
                let done = match self.ops[at as usize] {
                    Op::Byte(s) => {
                        has(&self.sets[usize::from(s)], b)
                            && self.follow(at + 1, text, pos + 1, then, stack, steps)
                    }
                    Op::UpTo(s, _) if now.left[at as usize] > 0 && has(&self.sets[usize::from(s)], b) => {
                        let left = now.left[at as usize] - 1;
                        let here = at as usize;
                        if then.seen[here] == then.round {
                            then.left[here] = then.left[here].max(left);
                            false
                        } else {
                            then.seen[here] = then.round;
                            then.left[here] = left;
                            then.list.push(at);
                            self.follow(at + 1, text, pos + 1, then, stack, steps)
                        }
                    }
                    _ => false,
                };
                if done {
                    return Some(pos + 1);
                }
            }
            std::mem::swap(now, then);
            pos += 1;
        }
        None
    }
}
