//! Takes HTTP/1 messages, TLS server names and DNS questions apart, a piece at a time.

use crate::unpack::Unpacker;

/// Longest start line with headers that is kept, and longest part of a body.
pub const MAX_HEAD: usize = 8 * 1024;
pub const MAX_BODY: usize = 8 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Head,
    /// So many bytes of the body are still to come.
    Body(u64),
    /// Until the connection ends, or what cannot be understood.
    Rest,
    ChunkSize,
    Chunk(u64),
    ChunkEnd,
    Trailer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// Everything was read, nothing new to look at.
    Nothing,
    /// The start line is complete, the headers are not.
    Line,
    /// The start line and the headers are complete, or more of very long headers.
    Head,
    /// More of the body, which begins at this place of `body`.
    Body(usize),
}

type Span = (usize, usize);

#[derive(Clone, Debug)]
pub struct Message {
    state: State,
    response: bool,
    head: Vec<u8>,
    pub body: Vec<u8>,
    line: Vec<u8>,
    method: Span,
    target: Span,
    pub uri: Vec<u8>,
    headers: Span,
    host: Span,
    agent: Span,
    cookie: Span,
    first_line: Span,
    status: Span,
    scanned: usize,
    /// Only the start line can be looked at so far.
    partial: bool,
    /// The headers are longer than what is kept.
    long: bool,
    length: Option<u64>,
    chunked: bool,
    /// The body begins like JSON.
    pub json: bool,
    /// The contents of a request body that is sent compressed, beside the body as it is: a device that does not know
    /// the header reads that one.
    unpacker: Option<Box<Unpacker>>,
    unpacked: Vec<u8>,
    unpacked_json: bool,
    /// Nothing but blanks came so far, in the body and in its unpacked contents.
    blank: [bool; 2],
}

/// What some servers take for a space in the first line: all that isspace() or a split() into words knows.
fn gap(b: u8) -> bool {
    matches!(b, b'\t' | 0x0b | 0x0c | 0x1c..=0x20 | 0x85 | 0xa0)
}

/// The longest method. Servers that take any word limit it at their buffer at most.
const MAX_METHOD: usize = 1024;
/// How much of a first line is waited for to see its version.
const MAX_LINE: usize = 2048;

/// Whether data that begins like this is a request. The method can be any word: small servers accept them all.
pub fn is_request(data: &[u8]) -> Option<bool> {
    let data = skip_blank(data);
    let end = data.iter().take(MAX_METHOD).position(|b| !b.is_ascii_graphic());
    let n = match end {
        Some(n) if n > 0 && gap(data[n]) => n,
        None if data.len() < MAX_METHOD => return None,
        _ => return Some(false),
    };
    // Some servers accept more than one space.
    let target = match data[n..].iter().position(|b| !gap(*b)) {
        Some(at) => &data[n + at..],
        None => return Some(true),
    };
    if matches!(target[0], b'/' | b'*' | b'h' | b'H' | b'.' | b'?') || has_scheme(target) {
        return Some(true);
    }
    // Some add a slash that is missing. Then the version tells.
    let line = target.split(|b| *b == b'\n').next().unwrap_or(target);
    if line
        .windows(6)
        .any(|w| gap(w[0]) && w[1..].eq_ignore_ascii_case(b"http/"))
    {
        Some(true)
    } else if line.len() < target.len() {
        Some(false)
    } else if target.len() < MAX_LINE {
        None
    } else {
        // No end in sight. What is readable so far can only be a long address.
        Some(line.iter().all(|b| b.is_ascii_graphic() || gap(*b)))
    }
}

/// "name://", of which the end may still be on its way. Servers pass over any name.
fn has_scheme(data: &[u8]) -> bool {
    let n = data
        .iter()
        .take(32)
        .take_while(|b| b.is_ascii_alphanumeric() || b"+-.".contains(b))
        .count();
    let rest = &data[n..data.len().min(n + 3)];
    n > 0 && rest == &b"://"[..rest.len()]
}

pub fn is_response(data: &[u8]) -> Option<bool> {
    let n = data.len().min(7);
    if data[..n].eq_ignore_ascii_case(&b"HTTP/1."[..n]) {
        (n == 7).then_some(true)
    } else {
        Some(false)
    }
}

/// What servers pass over before a request: empty lines, and some of them blanks too.
fn skip_blank(data: &[u8]) -> &[u8] {
    let n = data
        .iter()
        .take_while(|b| gap(**b) || matches!(b, b'\r' | b'\n'))
        .count();
    &data[n..]
}

fn trim(data: &[u8], mut span: Span) -> Span {
    while span.0 < span.1 && matches!(data[span.0], b' ' | b'\t') {
        span.0 += 1;
    }
    while span.0 < span.1 && matches!(data[span.1 - 1], b' ' | b'\t' | b'\r') {
        span.1 -= 1;
    }
    span
}

impl Message {
    pub fn new(response: bool) -> Message {
        Message {
            state: State::Head,
            response,
            head: Vec::new(),
            body: Vec::new(),
            line: Vec::new(),
            method: (0, 0),
            target: (0, 0),
            uri: Vec::new(),
            headers: (0, 0),
            host: (0, 0),
            agent: (0, 0),
            cookie: (0, 0),
            first_line: (0, 0),
            status: (0, 0),
            scanned: 0,
            partial: false,
            long: false,
            length: None,
            chunked: false,
            json: false,
            unpacker: None,
            unpacked: Vec::new(),
            unpacked_json: false,
            blank: [true; 2],
        }
    }

    pub fn bytes(&self) -> usize {
        self.head.capacity()
            + self.body.capacity()
            + self.uri.capacity()
            + self.line.capacity()
            + self.unpacked.capacity()
            + self.unpacker.as_ref().map_or(0, |u| u.bytes())
    }

    pub fn response(&self) -> bool {
        self.response
    }

    /// Whether headers and body can be looked at.
    pub fn has_headers(&self) -> bool {
        !self.partial
    }

    /// The connection ended. Some servers answer a request that lacks the empty line then.
    pub fn finish(&mut self) -> Event {
        if self.state != State::Head || self.is_done() || self.head.is_empty() {
            return Event::Nothing;
        }
        self.take_apart();
        Event::Head
    }

    /// Whether what comes next is another message.
    pub fn over(&self) -> bool {
        self.state == State::Head && (self.head.is_empty() || self.is_done())
    }

    pub fn method(&self) -> &[u8] {
        &self.head[self.method.0..self.method.1]
    }
    pub fn target(&self) -> &[u8] {
        &self.head[self.target.0..self.target.1]
    }
    pub fn headers(&self) -> &[u8] {
        &self.head[self.headers.0..self.headers.1]
    }
    pub fn host(&self) -> &[u8] {
        &self.head[self.host.0..self.host.1]
    }
    pub fn agent(&self) -> &[u8] {
        &self.head[self.agent.0..self.agent.1]
    }
    pub fn cookie(&self) -> &[u8] {
        &self.head[self.cookie.0..self.cookie.1]
    }
    pub fn first_line(&self) -> &[u8] {
        &self.head[self.first_line.0..self.first_line.1]
    }
    pub fn status(&self) -> &[u8] {
        &self.head[self.status.0..self.status.1]
    }

    /// Reads from the front of `data` until something new can be looked at. Returns how much was read.
    /// A message that is over is replaced by the next one on the same connection.
    pub fn read(&mut self, data: &[u8]) -> (usize, Event) {
        let mut at = 0;
        // Where the contents of the chunks that were just read begin.
        let mut new = None;
        while at < data.len() {
            if new.is_some() && matches!(self.state, State::Head | State::Rest) {
                break;
            }
            let rest = &data[at..];
            match self.state {
                State::Head => {
                    if self.is_done() {
                        let skipped = rest.len() - skip_blank(rest).len();
                        if skipped > 0 {
                            at += skipped;
                            continue;
                        }
                        *self = Message::new(self.response);
                    } else if self.long && self.head.len() == MAX_HEAD {
                        self.shorten();
                    }
                    let room = MAX_HEAD - self.head.len();
                    let before = self.head.len();
                    self.head.extend_from_slice(&rest[..rest.len().min(room)]);
                    if let Some(end) = self.end_of_head() {
                        self.head.truncate(end);
                        at += end - before;
                        self.take_apart();
                        return (at, Event::Head);
                    }
                    if self.head.len() == MAX_HEAD {
                        // A head this long is looked at in parts. Without an end of its first line it counts as body.
                        at += room;
                        self.take_apart();
                        self.long = self.first_line.1 < MAX_HEAD / 2;
                        self.state = if self.long { State::Head } else { State::Rest };
                        self.scanned = MAX_HEAD;
                        return (at, Event::Head);
                    }
                    if !self.partial && !self.long && self.head.contains(&b'\n') {
                        // A server may answer already now.
                        self.take_apart();
                        self.partial = true;
                        self.state = State::Head;
                        self.scanned = self.head.len();
                        return (data.len(), Event::Line);
                    }
                    return (data.len(), Event::Nothing);
                }
                State::Body(left) => {
                    let n = usize::try_from(left)
                        .unwrap_or(usize::MAX)
                        .min(rest.len())
                        .min(MAX_BODY / 2);
                    let from = self.keep(&rest[..n]);
                    self.state = if left == n as u64 {
                        State::Head
                    } else {
                        State::Body(left - n as u64)
                    };
                    if self.state == State::Head {
                        self.head_later();
                    }
                    return (at + n, Event::Body(from));
                }
                State::Rest => {
                    let n = rest.len().min(MAX_BODY / 2);
                    return (at + n, Event::Body(self.keep(&rest[..n])));
                }
                State::Chunk(left) => {
                    let n = usize::try_from(left)
                        .unwrap_or(usize::MAX)
                        .min(rest.len())
                        .min(MAX_BODY / 2);
                    // Tiny chunks are looked at together. One by one, each would cost as much as a whole packet.
                    if new.is_some() && self.body.len() + n > MAX_BODY {
                        break;
                    }
                    let from = self.keep(&rest[..n]);
                    new.get_or_insert(from);
                    self.state = if left == n as u64 {
                        State::ChunkEnd
                    } else {
                        State::Chunk(left - n as u64)
                    };
                    at += n;
                }
                State::ChunkSize | State::ChunkEnd | State::Trailer => {
                    let end = rest.iter().position(|&b| b == b'\n');
                    let n = end.map_or(rest.len(), |e| e + 1);
                    self.line.extend_from_slice(&rest[..n]);
                    at += n;
                    if self.state == State::ChunkSize && !may_be_size(&self.line, self.length.is_none()) {
                        // Not in chunks after all: a server that does not know them reads all of it.
                        let line = std::mem::take(&mut self.line);
                        let from = self.keep(&line);
                        new.get_or_insert(from);
                        self.state = State::Rest;
                        continue;
                    }
                    if end.is_none() && self.line.len() <= 256 {
                        break;
                    }
                    let line = std::mem::take(&mut self.line);
                    let text = line.trim_ascii_both();
                    self.state = match self.state {
                        State::ChunkEnd if text.is_empty() => State::ChunkSize,
                        State::Trailer if text.is_empty() => {
                            self.head_later();
                            State::Head
                        }
                        State::Trailer => State::Trailer,
                        State::ChunkSize => match chunk_size(text) {
                            Some(0) => State::Trailer,
                            Some(n) => State::Chunk(n),
                            None => State::Rest,
                        },
                        _ => State::Rest,
                    };
                }
            }
        }
        (at, new.map_or(Event::Nothing, Event::Body))
    }

    /// Of a long head, keeps the first line and the end.
    fn shorten(&mut self) {
        let mut head = self.head[self.first_line.0..self.first_line.1].to_vec();
        head.extend_from_slice(b"\r\n");
        let line = self.first_line.1 - self.first_line.0;
        let rest = head.len();
        head.extend_from_slice(&self.head[MAX_HEAD - MAX_HEAD / 8..]);
        // What was found before now lies elsewhere, or is gone.
        let from = self.first_line.0;
        for span in [&mut self.method, &mut self.target, &mut self.status] {
            *span = (span.0.saturating_sub(from), span.1.saturating_sub(from));
        }
        self.first_line = (0, line);
        self.headers = (rest, head.len());
        (self.host, self.agent, self.cookie) = ((0, 0), (0, 0), (0, 0));
        self.head = head;
        self.scanned = self.head.len();
    }

    /// Unpacks the next part of a compressed body, from `at` on. Returns where the new contents begin. They take the
    /// place of the body until `swap` is called again. `work`: how much it may still cost.
    pub fn unpack(&mut self, part: &[u8], at: &mut usize, work: &mut usize) -> Option<usize> {
        let mut new = Vec::new();
        while new.is_empty() && *at < part.len() {
            let unpacker = self.unpacker.as_mut()?;
            *at += unpacker.read(&part[*at..], &mut new);
            *work = work.saturating_sub(std::mem::take(&mut unpacker.work));
            if unpacker.is_over() || *work == 0 {
                self.unpacker = None;
            }
        }
        if new.is_empty() {
            return None;
        }
        self.swap();
        Some(self.keep(&new))
    }

    pub fn is_packed(&self) -> bool {
        self.unpacker.is_some()
    }

    /// Exchanges the body and its unpacked contents.
    pub fn swap(&mut self) {
        std::mem::swap(&mut self.body, &mut self.unpacked);
        std::mem::swap(&mut self.json, &mut self.unpacked_json);
        self.blank.swap(0, 1);
    }

    /// Bytes of the body that went by unseen.
    pub fn skip(&mut self, bytes: u64) {
        if bytes > 0 {
            self.unpacker = None;
        }
        if let State::Body(left) = self.state {
            self.state = if left > bytes {
                State::Body(left - bytes)
            } else {
                State::Rest
            };
        }
    }

    /// The views stay valid until the next message begins.
    fn head_later(&mut self) {
        self.scanned = 0;
        self.state = State::Head;
    }

    /// Adds to the body and returns where the new part begins. Of a long body only the last part is kept.
    fn keep(&mut self, new: &[u8]) -> usize {
        if self.blank[0] {
            let first = new.iter().find(|b| !b.is_ascii_whitespace());
            self.json = matches!(first, Some(b'{' | b'[' | b'"'));
            self.blank[0] = first.is_none();
        }
        // In small steps, so that nothing that spans two of them is lost.
        if self.body.len() + new.len() > MAX_BODY {
            let excess = (self.body.len() + new.len() - MAX_BODY / 2).min(self.body.len());
            self.body.drain(..excess);
        }
        let from = self.body.len();
        self.body.extend_from_slice(new);
        from
    }

    /// The place after the empty line. Bare line feeds count, as they do for many small servers.
    fn end_of_head(&mut self) -> Option<usize> {
        let from = self.scanned.saturating_sub(3);
        self.scanned = self.head.len();
        for i in from..self.head.len() {
            if self.head[i] == b'\n' {
                match (self.head.get(i + 1), self.head.get(i + 2)) {
                    (Some(b'\n'), _) => return Some(i + 2),
                    (Some(b'\r'), Some(b'\n')) => return Some(i + 3),
                    _ => {}
                }
            }
        }
        None
    }

    fn take_apart(&mut self) {
        let head = std::mem::take(&mut self.head);
        self.partial = false;
        let line_end = |from: usize| {
            head[from..]
                .iter()
                .position(|&b| b == b'\n')
                .map_or(head.len(), |n| from + n)
        };
        let end = line_end(0);
        self.first_line = trim(&head, (0, end));
        let line = self.first_line;
        let first_space = head[..line.1].iter().position(|&b| gap(b)).unwrap_or(line.1);
        if self.response {
            let from = (first_space + 1).min(line.1);
            self.status = (from, (from + 3).min(line.1));
        } else {
            self.method = (0, first_space);
            let from = (first_space + 1).min(line.1);
            // The last word is the version. Spaces before it belong to the target, as some servers see it.
            let to = head[from..line.1]
                .iter()
                .rposition(|&b| gap(b))
                .map_or(line.1, |n| from + n);
            let version = head[(to + 1).min(line.1)..line.1]
                .to_ascii_lowercase()
                .starts_with(b"http/");
            let to = if version { to } else { line.1 };
            let more = head[from..to].iter().take_while(|b| gap(**b)).count();
            self.target = trim(&head, (from + more, to));
            self.uri = normal(&head[self.target.0..self.target.1]);
        }
        let mut at = (end + 1).min(head.len());
        self.headers = (at, head.len());
        let (mut length, mut chunked) = (self.length, self.chunked);
        while at < head.len() {
            let end = line_end(at);
            if let Some(colon) = head[at..end].iter().position(|&b| b == b':') {
                let name = trim(&head, (at, at + colon));
                let value = trim(&head, (at + colon + 1, end));
                let name = head[name.0..name.1].to_ascii_lowercase();
                let text = &head[value.0..value.1];
                match name.as_slice() {
                    b"host" => self.host = value,
                    b"user-agent" => self.agent = value,
                    b"cookie" => self.cookie = value,
                    b"content-length" => {
                        // As atoi() reads it. If there are two, servers differ in which one counts.
                        let text = text.strip_prefix(b"+").unwrap_or(text);
                        let digits = text.iter().take_while(|b| b.is_ascii_digit());
                        let new = digits.fold(None, |n: Option<u64>, b| {
                            Some(
                                n.unwrap_or(0)
                                    .saturating_mul(10)
                                    .saturating_add(u64::from(b - b'0')),
                            )
                        });
                        length = length.max(new);
                    }
                    b"content-encoding" if !self.response && self.unpacker.is_none() => {
                        let text = text.to_ascii_lowercase();
                        if has(&text, b"gzip") || has(&text, b"deflate") {
                            self.unpacker = Some(Box::default());
                        }
                    }
                    b"transfer-encoding" => chunked = text.to_ascii_lowercase().ends_with(b"chunked"),
                    _ => {}
                }
            }
            at = end + 1;
        }
        (self.length, self.chunked) = (length, chunked);
        let upgrade = self.response && head[self.status.0..self.status.1] == *b"101";
        self.state = match (chunked, length) {
            (true, _) => State::ChunkSize,
            _ if upgrade || (!self.response && head[..first_space] == *b"CONNECT") => State::Rest,
            (_, Some(0)) => State::Head,
            (_, Some(n)) => State::Body(n),
            _ if self.response => State::Rest,
            // A request without a length has no body; if one follows all the same, it is read as a new message.
            _ => State::Head,
        };
        if self.state == State::Head {
            self.scanned = 0;
        }
        self.head = head;
    }

    /// Whether the message is complete. It can still be looked at until more data is read.
    pub fn is_done(&self) -> bool {
        self.state == State::Head && self.scanned == 0
    }
}

trait TrimBoth {
    fn trim_ascii_both(&self) -> &[u8];
}

impl TrimBoth for Vec<u8> {
    fn trim_ascii_both(&self) -> &[u8] {
        let from = self
            .iter()
            .position(|b| !b.is_ascii_whitespace())
            .unwrap_or(self.len());
        let to = self
            .iter()
            .rposition(|b| !b.is_ascii_whitespace())
            .map_or(from, |n| n + 1);
        &self[from..to]
    }
}

fn has(text: &[u8], word: &[u8]) -> bool {
    text.windows(word.len()).any(|w| w == word)
}

/// Digits, blanks, and what follows a semicolon if that is allowed.
fn may_be_size(line: &[u8], more: bool) -> bool {
    let mut rest = line
        .iter()
        .skip_while(|b| b.is_ascii_whitespace())
        .skip_while(|b| b.is_ascii_hexdigit())
        .skip_while(|b| b.is_ascii_whitespace());
    rest.next().map_or(true, |&b| more && b == b';')
}

fn chunk_size(line: &[u8]) -> Option<u64> {
    let digits = line.iter().take_while(|b| b.is_ascii_hexdigit()).count();
    if digits == 0 || digits > 15 {
        return None;
    }
    u64::from_str_radix(std::str::from_utf8(&line[..digits]).ok()?, 16).ok()
}

/// The most bytes that become one when a text is decoded.
pub const MOST_CODED: usize = 6;

/// Decodes %xx once. `plus`: a plus sign becomes a space. `json`: \uXXXX and \/ are decoded too.
pub fn decode(text: &[u8], plus: bool, json: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let digit = |i: usize| text.get(i).and_then(|&b| (b as char).to_digit(16));
    let mut i = 0;
    while i < text.len() {
        match (text[i], digit(i + 1), digit(i + 2)) {
            (b'%', Some(a), Some(b)) => {
                out.push((a * 16 + b) as u8);
                i += 3;
            }
            (b'+', ..) if plus => {
                out.push(b' ');
                i += 1;
            }
            (b'\\', ..) if json => match (text.get(i + 1), text.get(i + 2..i + 6)) {
                (Some(b'u'), Some([b'0', b'0', ..])) if digit(i + 4) < Some(8) => {
                    match (digit(i + 4), digit(i + 5)) {
                        (Some(a), Some(b)) => out.push((a * 16 + b) as u8),
                        _ => out.extend_from_slice(&text[i..i + 6]),
                    }
                    i += 6;
                }
                (Some(b'/'), _) => {
                    out.push(b'/');
                    i += 2;
                }
                (Some(b'\\'), _) => {
                    out.extend_from_slice(b"\\\\");
                    i += 2;
                }
                _ => {
                    out.push(b'\\');
                    i += 1;
                }
            },
            (b, ..) => {
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

/// The request target as a server understands it.
pub fn normal(target: &[u8]) -> Vec<u8> {
    let mut text = target;
    // http://host/path is the same as /path.
    if text.len() > 7 && text[..7].eq_ignore_ascii_case(b"http://") {
        let after = &text[7..];
        text = after
            .iter()
            .position(|&b| b == b'/')
            .map_or(&b"/"[..], |n| &after[n..]);
    }
    let question = text.iter().position(|&b| b == b'?').unwrap_or(text.len());
    let path = decode(&text[..question], false, false);
    let mut out: Vec<u8> = Vec::with_capacity(text.len());
    let mut parts: Vec<usize> = Vec::new();
    for part in path.split(|&b| b == b'/') {
        match part {
            b"" | b"." => {}
            b".." => {
                if let Some(len) = parts.pop() {
                    out.truncate(len);
                } else {
                    out.extend_from_slice(b"/.."); // leads out of the served folder: keep it visible
                }
            }
            _ => {
                parts.push(out.len());
                out.push(b'/');
                out.extend_from_slice(part);
            }
        }
    }
    if out.is_empty() || matches!(path.last(), Some(b'/')) {
        out.push(b'/');
    }
    out.extend_from_slice(&decode(&text[question..], false, false));
    out
}

/// The name in the first question of a DNS message, in lower case.
pub fn dns_name(message: &[u8]) -> Option<Vec<u8>> {
    if message.get(4..6)? == [0, 0] || message.get(2)? >> 3 & 15 != 0 {
        return None;
    }
    let (mut at, mut name) = (12, Vec::new());
    loop {
        let len = usize::from(*message.get(at)?);
        if len == 0 {
            break;
        }
        if len > 63 || name.len() + len > 255 {
            return None; // a question has no pointers
        }
        if !name.is_empty() {
            name.push(b'.');
        }
        name.extend(
            message
                .get(at + 1..at + 1 + len)?
                .iter()
                .map(u8::to_ascii_lowercase),
        );
        at += len + 1;
    }
    Some(name)
}

/// What the start of a TLS connection says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Hello {
    /// More data is needed.
    Partial,
    Name(Vec<u8>),
    /// A complete greeting without a name, or no greeting.
    Nothing,
}

pub fn is_tls(data: &[u8]) -> Option<bool> {
    match data {
        [0x16, 3, v, ..] if *v <= 4 => Some(true),
        [] | [0x16] | [0x16, 3] => None,
        _ => Some(false),
    }
}

/// Reads the server name of a greeting, which may be spread over several records.
pub fn tls_name(data: &[u8]) -> Hello {
    let (mut hello, mut at) = (Vec::new(), 0);
    let mut whole = false;
    while let Some(head) = data.get(at..at + 5) {
        if head[0] != 0x16 {
            return Hello::Nothing;
        }
        let len = usize::from(u16::from_be_bytes([head[3], head[4]]));
        if len == 0 {
            return Hello::Nothing;
        }
        let end = (at + 5 + len).min(data.len());
        hello.extend_from_slice(&data[at + 5..end]);
        at += 5 + len;
        if hello.first().is_some_and(|&b| b != 1) {
            return Hello::Nothing;
        }
        if let Some(l) = hello.get(1..4) {
            let need = 4 + (usize::from(l[0]) << 16 | usize::from(l[1]) << 8 | usize::from(l[2]));
            if hello.len() >= need {
                hello.truncate(need);
                whole = true;
                break;
            }
        }
    }
    match (server_name(&hello), whole) {
        (Some(name), _) => Hello::Name(name),
        (None, true) => Hello::Nothing,
        (None, false) => Hello::Partial,
    }
}

fn server_name(hello: &[u8]) -> Option<Vec<u8>> {
    let two = |at: usize| {
        Some(usize::from(u16::from_be_bytes(
            hello.get(at..at + 2)?.try_into().ok()?,
        )))
    };
    let mut at = 4 + 2 + 32;
    at += 1 + usize::from(*hello.get(at)?);
    at += 2 + two(at)?;
    at += 1 + usize::from(*hello.get(at)?);
    at += 2;
    loop {
        let (kind, len) = (two(at)?, two(at + 2)?);
        at += 4;
        if kind == 0 {
            // List length, type of the name, its length.
            let n = two(at + 3)?;
            return Some(hello.get(at + 5..at + 5 + n)?.to_ascii_lowercase());
        }
        at += len;
    }
}
