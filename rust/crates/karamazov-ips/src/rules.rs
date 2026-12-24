//! Reads rules written in a subset of the Suricata rule language.
//!
//! A rule that uses something this engine cannot do is left out and counted, with the reason. It is never loaded with
//! a part missing, because such a rule would match more than its author meant.

use crate::packet::{is_v4, v4, Proto};
use crate::regex::{Flags, Regex};

/// Longest rule line that is read.
const MAX_LINE: usize = 16 * 1024;
const MAX_TESTS: usize = 40;

/// The part of the traffic that a test looks at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum Buffer {
    /// The bytes as they were sent.
    Raw,
    Method,
    /// The request target with %xx decoded once, repeated slashes joined and dot segments removed.
    Uri,
    /// The request target as it was sent.
    UriRaw,
    Header,
    Host,
    UserAgent,
    Cookie,
    /// The body without the marks of chunked encoding.
    Body,
    /// The body with %xx and plus signs decoded, as forms are sent.
    BodyDecoded,
    StatusCode,
    StatusLine,
    DnsQuery,
    TlsName,
}

pub const BUFFERS: usize = 14;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum App {
    Any,
    Http,
    Tls,
    Dns,
}

#[derive(Clone, Debug)]
pub struct Content {
    pub bytes: Vec<u8>,
    pub nocase: bool,
    pub negated: bool,
    pub offset: usize,
    pub depth: Option<usize>,
    pub distance: Option<i32>,
    pub within: Option<usize>,
    pub at_end: bool,
}

impl Content {
    pub fn relative(&self) -> bool {
        self.distance.is_some() || self.within.is_some()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    pub low: usize,
    pub high: usize,
}

impl Range {
    pub fn has(self, n: usize) -> bool {
        self.low <= n && n <= self.high
    }
}

#[derive(Clone, Debug)]
pub enum Test {
    Content(Content),
    Regex {
        regex: Regex,
        negated: bool,
        relative: bool,
    },
    /// There is (or is not) a byte this far on.
    DataAt {
        distance: usize,
        negated: bool,
        relative: bool,
    },
    Size(Range),
}

impl Test {
    pub fn relative(&self) -> bool {
        match self {
            Test::Content(c) => c.relative(),
            Test::Regex { relative, .. } | Test::DataAt { relative, .. } => *relative,
            Test::Size(_) => false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Net {
    pub ip: [u8; 16],
    pub bits: u8,
}

impl Net {
    pub fn parse(text: &str) -> Option<Net> {
        let (ip, bits) = match text.split_once('/') {
            Some((ip, bits)) => (ip, Some(bits.parse::<u8>().ok()?)),
            None => (text, None),
        };
        let net = match ip.parse::<std::net::IpAddr>().ok()? {
            std::net::IpAddr::V4(a) => Net {
                ip: v4(a.octets()),
                bits: 96 + bits.unwrap_or(32),
            },
            std::net::IpAddr::V6(a) => Net {
                ip: a.octets(),
                bits: bits.unwrap_or(128),
            },
        };
        (net.bits <= 128).then_some(net)
    }

    pub fn has(&self, ip: &[u8; 16]) -> bool {
        // An IPv6 network such as ::/0 does not mean IPv4.
        if is_v4(ip) != (is_v4(&self.ip) && self.bits >= 96) {
            return false;
        }
        let mask = if self.bits == 0 {
            0
        } else {
            u128::MAX << (128 - u32::from(self.bits))
        };
        (u128::from_be_bytes(*ip) ^ u128::from_be_bytes(self.ip)) & mask == 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Place {
    Any,
    Home,
    Outside,
    Net(Net),
}

/// Empty means anything.
#[derive(Clone, Debug, Default)]
pub struct Places(pub Vec<(bool, Place)>);

impl Places {
    pub fn has(&self, ip: &[u8; 16], home: bool) -> bool {
        let is = |p: &Place| match p {
            Place::Any => true,
            Place::Home => home,
            Place::Outside => !home,
            Place::Net(n) => n.has(ip),
        };
        let mut wanted = self.0.iter().filter(|(not, _)| !not).peekable();
        (wanted.peek().is_none() || wanted.any(|(_, p)| is(p)))
            && !self.0.iter().any(|(not, p)| *not && is(p))
    }
}

/// Empty means anything.
#[derive(Clone, Debug, Default)]
pub struct Ports(pub Vec<(bool, u16, u16)>);

impl Ports {
    pub fn has(&self, port: u16) -> bool {
        let mut wanted = self.0.iter().filter(|(not, ..)| !not).peekable();
        (wanted.peek().is_none() || wanted.any(|&(_, a, b)| a <= port && port <= b))
            && !self.0.iter().any(|&(not, a, b)| not && a <= port && port <= b)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Way {
    Any,
    ToServer,
    ToClient,
}

#[derive(Clone, Debug)]
pub struct Rule {
    pub sid: u32,
    pub rev: u32,
    pub message: String,
    pub class: String,
    pub severity: u8,
    /// Whether the rule asks for the connection to be cut, not only reported.
    pub block: bool,
    /// `None`: TCP and UDP.
    pub proto: Option<Proto>,
    pub app: App,
    pub from: Places,
    pub from_ports: Ports,
    pub to: Places,
    pub to_ports: Ports,
    pub both_ways: bool,
    pub way: Way,
    pub packet_size: Option<Range>,
    pub tests: Vec<(Buffer, Vec<Test>)>,
    /// The content whose presence makes the rule worth testing.
    pub key: (Buffer, usize, usize),
}

impl Rule {
    pub fn key_content(&self) -> &Content {
        match &self.tests[self.key.1].1[self.key.2] {
            Test::Content(c) => c,
            _ => unreachable!("the key is chosen among the contents"),
        }
    }
}

type Parsed<T> = Result<T, &'static str>;

/// Splits at `sep` outside of brackets.
fn split_list(text: &str, sep: char) -> Vec<&str> {
    let (mut out, mut depth, mut start) = (Vec::new(), 0, 0);
    for (i, c) in text.char_indices() {
        match c {
            '[' => depth += 1,
            ']' => depth -= 1,
            c if c == sep && depth == 0 => {
                out.push(&text[start..i]);
                start = i + c.len_utf8();
            }
            _ => {}
        }
    }
    out.push(&text[start..]);
    out
}

fn inner(text: &str) -> Option<&str> {
    text.strip_prefix('[').and_then(|t| t.strip_suffix(']'))
}

fn places(text: &str, not: bool, out: &mut Vec<(bool, Place)>, depth: u8) -> Parsed<()> {
    let text = text.trim();
    if depth > 4 || out.len() > 4096 {
        return Err("the address list is too large");
    }
    if let Some(rest) = text.strip_prefix('!') {
        if not {
            return Err("a double negation in the addresses");
        }
        return places(rest, true, out, depth + 1);
    }
    if let Some(list) = inner(text) {
        for part in split_list(list, ',') {
            places(part, not, out, depth + 1)?;
        }
        return Ok(());
    }
    let place = match text {
        "any" => Place::Any,
        "$HOME_NET" | "$HTTP_SERVERS" | "$SMTP_SERVERS" | "$SQL_SERVERS" | "$DNS_SERVERS"
        | "$TELNET_SERVERS" => Place::Home,
        "$EXTERNAL_NET" => Place::Outside,
        t if t.starts_with('$') => return Err("an address variable that is not known"),
        t => Place::Net(Net::parse(t).ok_or("an address that cannot be read")?),
    };
    if !(place == Place::Any && !not) {
        out.push((not, place));
    } else if depth > 0 {
        out.push((false, Place::Any));
    }
    Ok(())
}

fn ports(text: &str, not: bool, out: &mut Vec<(bool, u16, u16)>, depth: u8) -> Parsed<()> {
    let text = text.trim();
    if depth > 4 || out.len() > 1024 {
        return Err("the port list is too large");
    }
    if let Some(rest) = text.strip_prefix('!') {
        if not {
            return Err("a double negation in the ports");
        }
        return ports(rest, true, out, depth + 1);
    }
    if let Some(list) = inner(text) {
        for part in split_list(list, ',') {
            ports(part, not, out, depth + 1)?;
        }
        return Ok(());
    }
    let bad = "a port that cannot be read";
    let number = |t: &str| t.trim().parse::<u16>().map_err(|_| bad);
    let range = match text {
        "any" if not => return Err(bad),
        "any" => {
            if depth > 0 {
                out.push((false, 0, u16::MAX));
            }
            return Ok(());
        }
        // The engine recognises HTTP by its content, so the variable needs no port list.
        "$HTTP_PORTS" if !not => (0, u16::MAX),
        "$HTTP_PORTS" => (80, 80),
        "$SSH_PORTS" => (22, 22),
        "$FTP_PORTS" => (21, 21),
        "$ORACLE_PORTS" => (1521, 1521),
        "$SHELLCODE_PORTS" if !not => {
            out.push((true, 80, 80));
            return Ok(());
        }
        t if t.starts_with('$') => return Err("a port variable that is not known"),
        t => match t.split_once(':') {
            None => (number(t)?, number(t)?),
            Some(("", high)) => (0, number(high)?),
            Some((low, "")) => (number(low)?, u16::MAX),
            Some((low, high)) => (number(low)?, number(high)?),
        },
    };
    out.push((not, range.0, range.1));
    Ok(())
}

/// Splits `a:b; c; d:"x;y";` into names and values. A backslash protects the next character.
fn options(text: &str) -> Parsed<Vec<(&str, &str)>> {
    let (mut out, mut start, mut quoted, mut escaped) = (Vec::new(), 0, false, false);
    for (i, b) in text.bytes().enumerate() {
        match b {
            _ if escaped => escaped = false,
            b'\\' => escaped = true,
            b'"' => quoted = !quoted,
            b';' if !quoted => {
                let one = text[start..i].trim();
                start = i + 1;
                if !one.is_empty() {
                    let (name, value) = one.split_once(':').unwrap_or((one, ""));
                    out.push((name.trim(), value.trim()));
                }
            }
            _ => {}
        }
    }
    if quoted || !text[start..].trim().is_empty() {
        return Err("the options are not complete");
    }
    Ok(out)
}

/// `!"..."` or `"..."`: whether it is negated, and the text.
fn quoted(value: &str) -> Parsed<(bool, &str)> {
    let (not, rest) = match value.strip_prefix('!') {
        Some(rest) => (true, rest.trim()),
        None => (false, value),
    };
    let text = rest
        .strip_prefix('"')
        .and_then(|t| t.strip_suffix('"'))
        .ok_or("quotation marks are missing")?;
    Ok((not, text))
}

fn content_bytes(text: &str) -> Parsed<Vec<u8>> {
    let bad = "a content that cannot be read";
    let (mut out, mut hex, mut digits) = (Vec::new(), false, Vec::new());
    let mut bytes = text.bytes();
    while let Some(b) = bytes.next() {
        match b {
            b'|' => {
                if hex {
                    if digits.len() % 2 != 0 {
                        return Err(bad);
                    }
                    out.extend(digits.chunks(2).map(|d: &[u8]| d[0] << 4 | d[1]));
                    digits.clear();
                }
                hex = !hex;
            }
            b' ' if hex => {}
            _ if hex => digits.push((b as char).to_digit(16).ok_or(bad)? as u8),
            b'\\' => out.push(bytes.next().ok_or(bad)?),
            _ => out.push(b),
        }
    }
    if hex || out.is_empty() || out.len() > 1024 {
        return Err(bad);
    }
    Ok(out)
}

/// `5`, `>5`, `<5` or `5<>9` (between, without the ends).
fn range(text: &str) -> Parsed<Range> {
    let bad = "a size that cannot be read";
    let number = |t: &str| t.trim().parse::<usize>().map_err(|_| bad);
    let text = text
        .strip_suffix(",norm")
        .or_else(|| text.strip_suffix(",raw"))
        .unwrap_or(text);
    if let Some((low, high)) = text.split_once("<>") {
        return Ok(Range {
            low: number(low)? + 1,
            high: number(high)?.saturating_sub(1),
        });
    }
    if let Some(low) = text.strip_prefix(">=") {
        return Ok(Range {
            low: number(low)?,
            high: usize::MAX,
        });
    }
    if let Some(high) = text.strip_prefix("<=") {
        return Ok(Range {
            low: 0,
            high: number(high)?,
        });
    }
    if let Some(low) = text.strip_prefix('>') {
        return Ok(Range {
            low: number(low)? + 1,
            high: usize::MAX,
        });
    }
    if let Some(high) = text.strip_prefix('<') {
        return Ok(Range {
            low: 0,
            high: number(high)?.saturating_sub(1),
        });
    }
    Ok(Range {
        low: number(text)?,
        high: number(text)?,
    })
}

fn sticky(name: &str) -> Option<Buffer> {
    Some(match name {
        "http.method" => Buffer::Method,
        "http.uri" => Buffer::Uri,
        "http.uri.raw" => Buffer::UriRaw,
        "http.header" | "http.header.raw" => Buffer::Header,
        "http.host" => Buffer::Host,
        "http.user_agent" => Buffer::UserAgent,
        "http.cookie" => Buffer::Cookie,
        "http.request_body" | "http.response_body" | "file.data" | "file_data" => Buffer::Body,
        "http.stat_code" => Buffer::StatusCode,
        "http.response_line" => Buffer::StatusLine,
        "dns.query" | "dns_query" => Buffer::DnsQuery,
        "tls.sni" | "tls_sni" => Buffer::TlsName,
        "pkt_data" => Buffer::Raw,
        _ => return None,
    })
}

/// The older way: the word comes after a content and says where that content is looked for.
fn modifier(name: &str) -> Option<Buffer> {
    Some(match name {
        "http_method" => Buffer::Method,
        "http_uri" => Buffer::Uri,
        "http_raw_uri" => Buffer::UriRaw,
        "http_header" | "http_raw_header" => Buffer::Header,
        "http_host" => Buffer::Host,
        "http_user_agent" => Buffer::UserAgent,
        "http_cookie" => Buffer::Cookie,
        "http_client_body" => Buffer::Body,
        "http_stat_code" => Buffer::StatusCode,
        _ => return None,
    })
}

fn regex(value: &str) -> Parsed<(Option<Buffer>, Test)> {
    let (negated, text) = quoted(value)?;
    let text = text.strip_prefix('/').ok_or("an expression without slashes")?;
    let end = text.rfind('/').ok_or("an expression without slashes")?;
    let (mut flags, mut relative, mut buffer) = (Flags::default(), false, None);
    let mut body = Vec::new();
    for c in text[end + 1..].bytes() {
        let place = match c {
            b'i' => {
                flags.nocase = true;
                continue;
            }
            b's' => {
                flags.dot_newline = true;
                continue;
            }
            b'm' => {
                flags.multiline = true;
                continue;
            }
            b'R' => {
                relative = true;
                continue;
            }
            b'U' => Buffer::Uri,
            b'I' => Buffer::UriRaw,
            b'P' | b'Q' => Buffer::Body,
            b'H' | b'D' => Buffer::Header,
            b'M' => Buffer::Method,
            b'C' => Buffer::Cookie,
            b'V' => Buffer::UserAgent,
            b'W' => Buffer::Host,
            b'S' => Buffer::StatusCode,
            _ => return Err("an option of an expression that is not supported"),
        };
        buffer = Some(place);
    }
    // The rule language protects these three characters itself.
    let mut bytes = text[..end].bytes().peekable();
    while let Some(b) = bytes.next() {
        match b {
            b'\\' => match bytes.next() {
                Some(c @ (b';' | b'"' | b':' | b'/')) => body.push(c),
                Some(c) => body.extend([b'\\', c]),
                None => return Err("the expression ends too early"),
            },
            b => body.push(b),
        }
    }
    let regex = Regex::new(&body, flags)?;
    Ok((
        buffer,
        Test::Regex {
            regex,
            negated,
            relative,
        },
    ))
}

/// Severity by class, as in Suricata's classification file.
fn class_severity(class: &str) -> u8 {
    match class {
        "attempted-admin"
        | "attempted-user"
        | "successful-admin"
        | "successful-user"
        | "trojan-activity"
        | "web-application-attack"
        | "shellcode-detect"
        | "policy-violation"
        | "inappropriate-content"
        | "unsuccessful-user"
        | "exploit-kit"
        | "command-and-control"
        | "domain-c2"
        | "targeted-activity"
        | "credential-theft"
        | "social-engineering" => 1,
        "not-suspicious"
        | "unknown"
        | "protocol-command-decode"
        | "misc-activity"
        | "network-scan"
        | "string-detect"
        | "icmp-event"
        | "tcp-connection" => 3,
        _ => 2,
    }
}

/// Reads one line. `Ok(None)` for an empty line or a comment.
pub fn parse_line(line: &str) -> Parsed<Option<Rule>> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return Ok(None);
    }
    if line.len() > MAX_LINE {
        return Err("the line is too long");
    }
    let (head, rest) = line.split_once('(').ok_or("the options are missing")?;
    let body = rest
        .trim_end()
        .strip_suffix(')')
        .ok_or("the options are not complete")?;
    // Spaces are allowed inside of lists.
    let (mut words, mut depth) = (vec![String::new()], 0);
    for c in head.chars() {
        depth += i32::from(c == '[') - i32::from(c == ']');
        if c.is_whitespace() {
            if depth == 0 && !words[words.len() - 1].is_empty() {
                words.push(String::new());
            }
        } else if let Some(w) = words.last_mut() {
            w.push(c);
        }
    }
    words.retain(|w| !w.is_empty());
    let [action, proto, from, from_ports, arrow, to, to_ports] = words.as_slice() else {
        return Err("the head does not have seven words");
    };
    let block = match action.as_str() {
        "alert" => false,
        "drop" | "reject" => true,
        _ => return Err("an action other than alert or drop"),
    };
    let (proto, app) = match proto.as_str() {
        "tcp" | "tcp-pkt" | "tcp-stream" => (Some(Proto::Tcp), App::Any),
        "udp" => (Some(Proto::Udp), App::Any),
        "ip" => (None, App::Any),
        "http" | "http1" => (Some(Proto::Tcp), App::Http),
        "tls" => (Some(Proto::Tcp), App::Tls),
        "dns" => (None, App::Dns),
        _ => return Err("a protocol that is not supported"),
    };
    let mut rule = Rule {
        sid: 0,
        rev: 1,
        message: String::new(),
        class: String::new(),
        severity: 0,
        block,
        proto,
        app,
        from: Places::default(),
        from_ports: Ports::default(),
        to: Places::default(),
        to_ports: Ports::default(),
        both_ways: match arrow.as_str() {
            "->" => false,
            "<>" => true,
            _ => return Err("the direction cannot be read"),
        },
        way: Way::Any,
        packet_size: None,
        tests: Vec::new(),
        key: (Buffer::Raw, 0, 0),
    };
    places(from, false, &mut rule.from.0, 0)?;
    places(to, false, &mut rule.to.0, 0)?;
    ports(from_ports, false, &mut rule.from_ports.0, 0)?;
    ports(to_ports, false, &mut rule.to_ports.0, 0)?;

    let mut tests: Vec<(Buffer, Test)> = Vec::new();
    let mut place = Buffer::Raw;
    let mut fast = None;
    for (name, value) in options(body)? {
        if tests.len() > MAX_TESTS {
            return Err("too many tests");
        }
        let last = tests.len().wrapping_sub(1);
        let number = || value.parse::<usize>().map_err(|_| "a number that cannot be read");
        if let Some(b) = sticky(name) {
            place = b;
            continue;
        }
        if let Some(b) = modifier(name) {
            tests.get_mut(last).ok_or("a word without its content")?.0 = b;
            continue;
        }
        match name {
            "msg" => {
                rule.message = quoted(value)?
                    .1
                    .replace('\\', "")
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(200)
                    .collect()
            }
            "sid" => rule.sid = value.parse().map_err(|_| "a rule number that cannot be read")?,
            "rev" => rule.rev = value.parse().unwrap_or(1),
            "classtype" => {
                rule.class = value.chars().take(64).collect();
                if rule.severity == 0 {
                    rule.severity = class_severity(value);
                }
            }
            "priority" => rule.severity = value.parse().map_err(|_| "a priority that cannot be read")?,
            "reference" | "metadata" | "gid" | "target" | "noalert_reason" => {}
            // Fewer notices, not fewer matches: the engine limits repeats itself.
            "threshold" if value.replace(' ', "").contains("typelimit") => {}
            "flow" => {
                for word in value.split(',').map(str::trim) {
                    match word {
                        "to_server" | "from_client" => rule.way = Way::ToServer,
                        "to_client" | "from_server" => rule.way = Way::ToClient,
                        "established" | "only_stream" | "no_stream" | "stateless" => {}
                        _ => return Err("a flow option that is not supported"),
                    }
                }
            }
            "flowbits" if value.starts_with("set,") || value.starts_with("unset,") => {}
            "url_decode" if place == Buffer::Body => place = Buffer::BodyDecoded,
            "content" => {
                let (value, more) = match value.rfind('"') {
                    Some(end) => value.split_at(end + 1),
                    None => return Err("quotation marks are missing"),
                };
                if !more.trim().is_empty() {
                    return Err("a content with its options in one word");
                }
                let (negated, text) = quoted(value)?;
                let bytes = content_bytes(text)?;
                let c = Content {
                    bytes,
                    nocase: false,
                    negated,
                    offset: 0,
                    depth: None,
                    distance: None,
                    within: None,
                    at_end: false,
                };
                tests.push((place, Test::Content(c)));
            }
            "pcre" => {
                let (buffer, test) = regex(value)?;
                tests.push((buffer.unwrap_or(place), test));
            }
            "nocase" | "offset" | "depth" | "distance" | "within" | "startswith" | "endswith"
            | "fast_pattern" | "rawbytes" => {
                let Some((_, Test::Content(c))) = tests.get_mut(last) else {
                    return Err("a word without its content");
                };
                let signed = || value.parse::<i32>().map_err(|_| "a number that cannot be read");
                match name {
                    "nocase" => c.nocase = true,
                    "offset" => c.offset = number()?,
                    "depth" => c.depth = Some(number()?),
                    "distance" => c.distance = Some(signed()?),
                    "within" => c.within = Some(number()?),
                    "startswith" => c.depth = Some(c.bytes.len()),
                    "endswith" => c.at_end = true,
                    // `only` and a part of the content are hints for speed.
                    "fast_pattern" => fast = Some(last),
                    _ => {}
                }
            }
            "dsize" => rule.packet_size = Some(range(value)?),
            "bsize" => tests.push((place, Test::Size(range(value)?))),
            "urilen" => tests.push((
                if value.ends_with(",raw") {
                    Buffer::UriRaw
                } else {
                    Buffer::Uri
                },
                Test::Size(range(value)?),
            )),
            "isdataat" => {
                let (negated, text) = value.strip_prefix('!').map_or((false, value), |t| (true, t));
                let mut words = text.split(',').map(str::trim);
                let distance = words
                    .next()
                    .and_then(|w| w.parse().ok())
                    .ok_or("a number that cannot be read")?;
                let mut relative = false;
                for w in words {
                    match w {
                        "relative" => relative = true,
                        "rawbytes" => {}
                        _ => return Err("an option of isdataat that is not supported"),
                    }
                }
                tests.push((
                    place,
                    Test::DataAt {
                        distance,
                        negated,
                        relative,
                    },
                ));
            }
            _ => return Err("a word that is not supported"),
        }
    }
    if rule.sid == 0 {
        return Err("the rule has no number");
    }
    if rule.severity == 0 {
        rule.severity = 3;
    }
    for (_, test) in &mut tests {
        if let Test::Content(c) = test {
            if c.nocase {
                c.bytes.make_ascii_lowercase();
            }
            if c.depth.is_some_and(|d| d < c.bytes.len()) || c.within.is_some_and(|w| w < c.bytes.len()) {
                return Err("a content that does not fit its own limits");
            }
        }
    }
    // The content that decides if the rule is looked at: the author's choice, else the longest.
    let usable = |t: &(Buffer, Test)| match &t.1 {
        Test::Content(c) if !c.negated && c.bytes.len() >= 2 => Some(c.bytes.len()),
        _ => None,
    };
    let key = fast
        .filter(|&i| usable(&tests[i]).is_some())
        .or_else(|| {
            (0..tests.len())
                .filter(|&i| usable(&tests[i]).is_some())
                .max_by_key(|&i| (usable(&tests[i]), usize::MAX - i))
        })
        .ok_or("no content of two bytes or more to look for")?;
    for (i, (buffer, test)) in tests.into_iter().enumerate() {
        let group = match rule.tests.iter().position(|g| g.0 == buffer) {
            Some(g) => g,
            None => {
                rule.tests.push((buffer, Vec::new()));
                rule.tests.len() - 1
            }
        };
        rule.tests[group].1.push(test);
        if i == key {
            rule.key = (buffer, group, rule.tests[group].1.len() - 1);
        }
    }
    let http = rule
        .tests
        .iter()
        .any(|g| (Buffer::Method..=Buffer::StatusLine).contains(&g.0));
    let dns = rule.tests.iter().any(|g| g.0 == Buffer::DnsQuery);
    let tls = rule.tests.iter().any(|g| g.0 == Buffer::TlsName);
    match (rule.app, http, dns, tls) {
        (_, false, false, false) => {}
        (App::Any | App::Http, true, false, false) => rule.app = App::Http,
        (App::Any | App::Dns, false, true, false) => rule.app = App::Dns,
        (App::Any | App::Tls, false, false, true) => rule.app = App::Tls,
        _ => return Err("tests of two protocols in one rule"),
    }
    rule.tests.shrink_to_fit();
    Ok(Some(rule))
}

#[derive(Debug, Default)]
pub struct Loaded {
    pub rules: Vec<Rule>,
    /// Reason and how many rules were left out for it.
    pub left_out: std::collections::BTreeMap<&'static str, usize>,
}

impl Loaded {
    /// Adds the rules of one file. A number that is already there keeps its first rule.
    pub fn add(&mut self, text: &str, limit: usize) {
        let mut known: std::collections::HashSet<u32> = self.rules.iter().map(|r| r.sid).collect();
        for line in text.lines() {
            let reason = match parse_line(line) {
                Ok(None) => continue,
                Ok(Some(_)) if self.rules.len() >= limit => "more rules than this router's memory allows",
                Ok(Some(rule)) if known.insert(rule.sid) => {
                    self.rules.push(rule);
                    continue;
                }
                Ok(Some(_)) => "the number is used twice",
                Err(reason) => reason,
            };
            *self.left_out.entry(reason).or_default() += 1;
        }
    }
}
