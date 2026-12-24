//! Intrusion prevention for OpenWrt routers. The firewall hands over the first packets of each connection: it holds
//! them until this program has read them (`--prevent`), or sends a copy while they go on without delay.

#[cfg(target_os = "linux")]
mod netlink;
#[cfg(target_os = "linux")]
mod sys;

mod recording;

use karamazov_ips::engine::{as_json, Alert, Engine, Settings};
use karamazov_ips::rules::{Loaded, Net};
use std::time::{SystemTime, UNIX_EPOCH};

const USAGE: &str = "karamazov-ipsd --rules FILE [--rules FILE]... [options]

  --home NET[,NET]...  networks behind the router (default: the private ranges)
  --spare NET[,NET]... connections with these addresses are reported and never cut
  --without SID[,SID]  leave these rules out
  --prevent            hold packets and cut connections that match a drop rule
  --number N           queue or copy group for packets from the caller, N+1 for answers (default 77)
  --user NAME          run as this user after the start (default karamazov)
  --events SOCKET      where alerts are sent (default /var/run/karamazov/eve.sock)
  --stats FILE         counters, written every ten seconds
  --memory MB          for the contents of connections (default 4)
  --max-rules N        (default 20000)
  --check              read the rules, say what was left out, and stop
  --read FILE.pcap     read a recording instead of live traffic and print the alerts";

pub struct Options {
    rules: Vec<String>,
    home: Vec<Net>,
    spare: Vec<Net>,
    without: Vec<u32>,
    prevent: bool,
    number: u16,
    user: String,
    events: String,
    stats: Option<String>,
    memory: usize,
    max_rules: usize,
    check: bool,
    read: Option<String>,
}

fn nets(text: &str) -> Result<Vec<Net>, String> {
    text.split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(|t| Net::parse(t).ok_or_else(|| format!("'{t}' is no network")))
        .collect()
}

fn options() -> Result<Options, String> {
    let mut o = Options {
        rules: Vec::new(),
        home: nets("10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,fc00::/7,fe80::/10")?,
        spare: Vec::new(),
        without: Vec::new(),
        prevent: false,
        number: 77,
        user: "karamazov".into(),
        events: "/var/run/karamazov/eve.sock".into(),
        stats: None,
        memory: 4,
        max_rules: 20_000,
        check: false,
        read: None,
    };
    let mut args = std::env::args().skip(1);
    while let Some(name) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{name} needs a value"));
        let number = |v: String| v.parse::<usize>().map_err(|_| format!("'{v}' is no number"));
        match name.as_str() {
            "--rules" => o.rules.push(value()?),
            "--home" => o.home = nets(&value()?)?,
            "--spare" => o.spare = nets(&value()?)?,
            "--without" => {
                for v in value()?.split(',').map(str::trim).filter(|v| !v.is_empty()) {
                    o.without
                        .push(v.parse().map_err(|_| format!("'{v}' is no number of a rule"))?);
                }
            }
            "--prevent" => o.prevent = true,
            "--number" => o.number = u16::try_from(number(value()?)?).map_err(|_| "--number is too large")?,
            "--user" => o.user = value()?,
            "--events" => o.events = value()?,
            "--stats" => o.stats = Some(value()?),
            "--memory" => o.memory = number(value()?)?.clamp(1, 1024),
            "--max-rules" => o.max_rules = number(value()?)?.clamp(1, 200_000),
            "--check" => o.check = true,
            "--read" => o.read = Some(value()?),
            _ => return Err(format!("{name} is not known\n\n{USAGE}")),
        }
    }
    if o.rules.is_empty() {
        return Err(USAGE.into());
    }
    Ok(o)
}

fn load(o: &Options) -> Result<Loaded, String> {
    const MAX_FILE: u64 = 64 << 20;
    let mut loaded = Loaded::default();
    for path in &o.rules {
        let meta = std::fs::metadata(path).map_err(|e| format!("{path}: {e}"))?;
        if meta.len() > MAX_FILE {
            return Err(format!("{path} is too large"));
        }
        let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
        loaded.add(&String::from_utf8_lossy(&bytes), o.max_rules);
    }
    loaded.rules.retain(|r| !o.without.contains(&r.sid));
    loaded.rules.shrink_to_fit();
    Ok(loaded)
}

pub fn seconds() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

fn run() -> Result<(), String> {
    let o = options()?;
    let loaded = load(&o)?;
    let left_out: usize = loaded.left_out.values().sum();
    eprintln!(
        "karamazov-ipsd: {} rules loaded, {left_out} left out",
        loaded.rules.len()
    );
    if o.check {
        for (reason, n) in &loaded.left_out {
            println!("{n}\t{reason}");
        }
        return Ok(());
    }
    if loaded.rules.is_empty() {
        return Err("no rule can be used".into());
    }
    let settings = Settings {
        prevent: o.prevent,
        home: o.home.clone(),
        max_flows: 1024 * o.memory,
        max_held: o.memory << 20,
        spared: o.spare.clone(),
    };
    let mut engine = Engine::new(loaded.rules, settings);
    if let Some(path) = &o.read {
        return recording::replay(path, &mut engine);
    }
    #[cfg(target_os = "linux")]
    return live::watch(&o, engine);
    #[cfg(not(target_os = "linux"))]
    Err("live traffic can only be read on Linux".into())
}

fn main() {
    if let Err(message) = run() {
        eprintln!("karamazov-ipsd: {message}");
        std::process::exit(1);
    }
}

fn lines(engine: &Engine, alerts: &mut Vec<Alert>, time: f64) -> String {
    alerts
        .drain(..)
        .map(|a| as_json(&a, &engine.rules[a.rule as usize], time))
        .collect()
}

#[cfg(target_os = "linux")]
mod live {
    use super::{lines, netlink, seconds, sys, Options};
    use karamazov_ips::engine::{Engine, Verdict};
    use karamazov_ips::packet::{intact, into_reset};
    use netlink::Message;
    use std::io::Write;
    use std::os::unix::net::UnixStream;
    use std::time::Instant;

    /// Packets that may wait in the kernel. A longer queue would only delay them.
    const QUEUE_LENGTH: u32 = 512;
    /// Most messages that are read before their verdicts are sent.
    const BATCH: usize = 32;

    /// Alerts to the behaviour engine. If it is away or busy they are counted and lost: packets do not wait for it.
    struct Events {
        path: String,
        socket: Option<UnixStream>,
        lost: u64,
    }

    impl Events {
        fn send(&mut self, text: &str) {
            for _ in 0..2 {
                if self.socket.is_none() {
                    self.socket = UnixStream::connect(&self.path)
                        .ok()
                        .filter(|s| s.set_nonblocking(true).is_ok());
                }
                match self.socket.as_mut().map(|s| s.write(text.as_bytes())) {
                    Some(Ok(n)) if n == text.len() => return,
                    None => break,
                    // Half a line would spoil the next one, so begin again.
                    Some(_) => self.socket = None,
                }
            }
            self.lost += 1;
        }
    }

    fn user(name: &str) -> Result<(u32, u32), String> {
        let text = std::fs::read_to_string("/etc/passwd").map_err(|e| format!("/etc/passwd: {e}"))?;
        text.lines()
            .map(|l| l.split(':').collect::<Vec<_>>())
            .find(|f| f.first() == Some(&name))
            .and_then(|f| Some((f.get(2)?.parse().ok()?, f.get(3)?.parse().ok()?)))
            .ok_or_else(|| format!("there is no user '{name}'"))
    }

    fn ask(link: &sys::Netlink, message: &[u8], buffer: &mut [u8]) -> Result<(), String> {
        link.send(message).map_err(|e| e.to_string())?;
        for _ in 0..20 {
            link.wait(100);
            while let Some(n) = link.receive(buffer).map_err(|e| e.to_string())? {
                let mut answer = None;
                netlink::read(&buffer[..n], |m| {
                    if let Message::Answer(code) = m {
                        answer = Some(code);
                    }
                });
                match answer {
                    Some(0) => return Ok(()),
                    Some(code) => return Err(std::io::Error::from_raw_os_error(code).to_string()),
                    None => {}
                }
            }
        }
        Err("the kernel did not answer".into())
    }

    fn write_stats(path: &str, engine: &Engine, events: &Events, prevent: bool) {
        let c = engine.counters;
        let (held, search) = engine.held();
        let text = format!(
            "{{\"prevent\":{prevent},\"rules\":{},\"packets\":{},\"bytes\":{},\"unreadable\":{},\"rules_tested\":{},\
             \"alerts\":{},\"blocked\":{},\"conflicts\":{},\"gaps\":{},\"skipped\":{},\"evicted\":{},\"connections\":{},\
             \"held_bytes\":{held},\"search_bytes\":{search},\"alerts_lost\":{},\"time\":{:.0}}}\n",
            engine.rules.len(), c.packets, c.bytes, c.unreadable, c.tested, c.alerts, c.blocked, c.conflicts, c.gaps,
            c.skipped, c.evicted, engine.flows(), events.lost, seconds(),
        );
        let new = format!("{path}.tmp");
        if std::fs::write(&new, text).is_ok() {
            let _ = std::fs::rename(&new, path);
        }
    }

    pub fn watch(o: &Options, mut engine: Engine) -> Result<(), String> {
        sys::stop_on_signals();
        let link = sys::Netlink::open(1 << 20).map_err(|e| format!("netlink: {e}"))?;
        let mut buffer = vec![0u8; 256 * 1024];
        let answers = o.number.checked_add(1).ok_or("--number is too large")?;
        for number in [o.number, answers] {
            let requests = if o.prevent {
                netlink::bind_queue(number, QUEUE_LENGTH)
            } else {
                netlink::bind_log(number)
            };
            for r in requests {
                ask(&link, &r, &mut buffer)
                    .map_err(|e| format!("cannot get packets from the kernel ({number}): {e}"))?;
            }
        }
        // On OpenWrt it starts as the service user already, with the right to ask for packets and no other.
        if sys::is_root() {
            let (uid, gid) = user(&o.user)?;
            sys::become_user(uid, gid, o.prevent).map_err(|e| format!("cannot become {}: {e}", o.user))?;
        }
        sys::limit_rights(o.prevent)
            .and_then(|()| sys::no_new_rights())
            .map_err(|e| format!("cannot give up rights: {e}"))?;
        if o.prevent {
            sys::watch_over_steps().map_err(|e| format!("timer: {e}"))?;
        }
        if !sys::confine().map_err(|e| format!("system call filter: {e}"))? {
            eprintln!(
                "karamazov-ipsd: no system call filter here, running with the service user's rights only"
            );
        }

        let mut events = Events {
            path: o.events.clone(),
            socket: None,
            lost: 0,
        };
        let (start, mut alerts, mut written) = (Instant::now(), Vec::new(), 0u64);
        while !sys::stopping() {
            link.wait(1000);
            let now = start.elapsed().as_millis() as u64 + 1;
            // The last packet of each queue that may pass but was not answered yet.
            let mut open: [Option<u32>; 2] = [None, None];
            let mut failed = None;
            sys::next_step();
            for _ in 0..BATCH {
                let n = match link.receive(&mut buffer) {
                    Ok(Some(n)) => n,
                    Ok(None) => break,
                    Err(e) => return Err(format!("netlink: {e}")),
                };
                netlink::read(&buffer[..n], |message| match message {
                    // A receiver throws a damaged packet away, so it must not count as read.
                    Message::Copy { data, .. } if !intact(data, true) => engine.counters.unreadable += 1,
                    Message::Held { queue, id, data } if !intact(data, false) => {
                        engine.counters.unreadable += 1;
                        open[usize::from(queue == answers)] = Some(id);
                    }
                    Message::Copy { group, data } => {
                        engine.packet(data, group == answers, now, &mut alerts);
                    }
                    Message::Held { queue, id, data } => {
                        let reply = queue == answers;
                        let last = &mut open[usize::from(reply)];
                        let answer = match engine.packet(data, reply, now, &mut alerts) {
                            Verdict::Pass => {
                                *last = Some(id);
                                return;
                            }
                            Verdict::Drop => netlink::drop_one(queue, id),
                            Verdict::Reset(seq) => match into_reset(data, seq) {
                                Some(reset) => netlink::replace(queue, id, &reset),
                                None => netlink::drop_one(queue, id),
                            },
                        };
                        if let Some(before) = last.take() {
                            failed = link
                                .send(&netlink::pass_up_to(queue, before))
                                .err()
                                .or(failed.take());
                        }
                        failed = link.send(&answer).err().or(failed.take());
                    }
                    Message::Answer(_) => {}
                });
            }
            for (queue, last) in [o.number, answers].into_iter().zip(open) {
                if let Some(id) = last {
                    failed = link.send(&netlink::pass_up_to(queue, id)).err().or(failed.take());
                }
            }
            sys::next_step();
            if let Some(e) = failed {
                // The kernel lets packets pass once nobody answers for the queue.
                return Err(format!("cannot answer for a packet: {e}"));
            }
            if !alerts.is_empty() {
                events.send(&lines(&engine, &mut alerts, seconds()));
            }
            if now >= written + 10_000 || written == 0 {
                written = now;
                engine.tidy(now);
                if let Some(path) = &o.stats {
                    write_stats(path, &engine, &events, o.prevent);
                }
            }
        }
        Ok(())
    }
}
