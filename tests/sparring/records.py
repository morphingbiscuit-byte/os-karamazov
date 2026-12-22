"""False log records: what a hostile or damaged source could hand to the engine. Case N is always the same.

Three readers take text from outside (conntrack lines, dnsmasq lines, inspection telemetry) and the detectors take EVE
records. For each record: no exception, no address that is not an address, no number out of range, and a well-formed
connection line must come out with the values that went in.
"""
import collections
import hashlib
import ipaddress
import json
import math
from pathlib import Path
import random
import sys

REPO = Path(__file__).resolve().parents[2]
for part in ("karamazov-heuristics", "karamazov-ml"):
    sys.path.insert(0, str(REPO / "daemon" / part))
import sources  # noqa: E402
from detectors import HeuristicDetectors  # noqa: E402
from zones import ZoneMap  # noqa: E402

ODD = [None, True, -1, 0, 10**400, -10**30, 1e308, float("nan"), float("inf"), "", " ", "\0", "\ud800", "é" * 40, "9" * 5000, "0x10",
       "1e9", "٣", "10.0.0.1", "010.0.0.1", "10.0.0.1%eth0", "fe80::1%lan", "::ffff:10.0.0.1", "10.0.0.1/8", [], {}, [[]] * 9,
       {"a": {"b": {}}}, "." * 300, "-" * 70, "a.b.c.example", "' OR 1=1 --", "<script>", "%s%n", "\r\nSet-Cookie: a", b"raw".hex()]
KEYS = ("src_ip", "dest_ip", "dst_ip", "src_port", "dest_port", "dst_port", "proto", "flow", "dns", "tls", "http", "alert", "event_type",
        "app_proto", "vlan", "in_iface", "ndpi_risk_score", "ml_features", "dpi", "av", "timestamp", "ts", "bytes_out", "bytes_in",
        "dns_query", "ja4", "ja4l", "user_agent", "http_uri", "sni", "category", "action", "rule_id", "risk_score", "app", "is_nrd")
INNER = ("rrname", "rrtype", "rcode", "type", "query", "sni", "ja4", "version", "hostname", "url", "status", "http_user_agent", "severity",
         "signature_id", "signature", "sha256", "bytes_toserver", "bytes_toclient", "pkts_toclient", "age")
DET = None


def address(r):
    return r.choice((f"10.{r.randrange(256)}.{r.randrange(256)}.{r.randrange(1, 255)}", f"203.0.113.{r.randrange(1, 255)}",
                     str(ipaddress.IPv6Address((0x20010DB8 << 96) + r.getrandbits(64)))))


def spoil(r, text):
    out = list(text)
    for _ in range(r.randrange(1, 5)):
        at = r.randrange(len(out) + 1)
        act = r.random()
        if act < .3 and out:
            del out[at - 1:at - 1 + r.randrange(1, 9)]
        elif act < .7:
            out.insert(at, r.choice(("=", " ", "[", "]", "src=", "dst=10.0.0.9 ", "\0", "\n", "é", "bytes=", "-1", "[DESTROY]", "9" * 40, "NXDOMAIN", " from ")))
        elif out:
            out[at - 1] = chr(r.choice((r.randrange(1, 128), r.randrange(128, 0x2FF))))
    return "".join(out)


def conntrack(r):
    a, b, p = address(r), address(r), r.choice(("tcp", "udp"))
    while ":" in a + b and (":" in a) != (":" in b):
        b = address(r)
    sp, dp, up, down = r.randrange(1, 65536), r.randrange(1, 65536), r.randrange(10**9), r.randrange(10**9)
    line = (f"[{1.7e9 + r.random() * 1e8:.6f}]\t[DESTROY] {p}      {6 if p == 'tcp' else 17} src={a} dst={b} sport={sp} dport={dp} packets=5 "
            f"bytes={up} src={b} dst={a} sport={dp} dport={sp} packets=4 bytes={down} [ASSURED] delta-time={r.randrange(9999)}")
    return line, (a, b, sp, dp, up, down)


def dnsmasq(r):
    name = f"n{r.getrandbits(40):x}.{r.choice(('shop', 'news', 'cdn'))}.example"
    return r.choice((f"Dec 22 10:00:00 dnsmasq[{r.randrange(9999)}]: query[{r.choice(('A', 'AAAA', 'TXT'))}] {name} from {address(r)}",
                     f"dnsmasq[7]: {r.randrange(99)} 10.0.0.5/{r.randrange(65536)} reply {name} is NXDOMAIN"))


def good_event(ev):
    if ev is None:
        return True
    for key in ("src_ip", "dest_ip"):
        if key in ev:
            ipaddress.ip_address(ev[key])
    for key in ("src_port", "dest_port"):
        if key in ev and not 0 <= ev[key] <= 65535:
            return False
    if any(v < 0 for v in ev.get("flow", {}).values()):
        return False
    return math.isfinite(ev["timestamp"]) and math.isfinite(ev.get("ndpi_risk_score", 0.0))


def event(r):
    ev = {"event_type": r.choice(("flow", "dns", "tls", "http", "alert", "dpi", "av")), "src_ip": address(r), "dest_ip": address(r),
          "dest_port": r.randrange(65536), "proto": r.choice(("TCP", "UDP")), "timestamp": 1.7e9 + r.random() * 1e6,
          "flow": {"bytes_toserver": r.randrange(10**7), "bytes_toclient": r.randrange(10**7), "pkts_toclient": r.randrange(9), "age": 3}}
    for key in r.sample(KEYS, r.randrange(1, 6)):
        ev[key] = r.choice(ODD) if r.random() < .6 else {k: r.choice(ODD) for k in r.sample(INNER, 4)}
    return ev


def one(n, parser):
    """-> (kind, verdict, digest)"""
    r = random.Random(f"record:{n}")
    kind = r.choice(("conntrack true", "conntrack false", "dnsmasq", "telemetry", "event", "event"))
    if kind.startswith("conntrack"):
        line, want = conntrack(r)
        if kind == "conntrack false":
            line = spoil(r, line)
        ev = sources.parse_conntrack_line(line)
        ok = good_event(ev)
        if kind == "conntrack true":
            ok = ok and ev is not None and want == (ev["src_ip"], ev["dest_ip"], ev["src_port"], ev["dest_port"],
                                                    ev["flow"]["bytes_toserver"], ev["flow"]["bytes_toclient"])
        text = line
    elif kind == "dnsmasq":
        text = dnsmasq(r)
        text = spoil(r, text) if r.random() < .7 else text
        ok = good_event(parser.parse(text))
    elif kind == "telemetry":
        ev = event(r)
        ev["dst_ip"] = ev.pop("dest_ip", None)
        text = repr(ev)
        ok = good_event(sources.normalize_dpid_event(ev))
    else:
        ev = event(r)
        text = repr(ev)
        found = DET.process_event(ev)
        ok = all(0 <= f.score <= 100 and math.isfinite(f.ts) and json.dumps(f.evidence, allow_nan=False) for f in found)
    return kind, "right" if ok else "wrong", hashlib.blake2b(text.encode("utf-8", "replace"), digest_size=8).digest()


def job(span):
    global DET
    zones = ZoneMap.from_config({"zones": [{"name": "LAN", "mode": "monitor", "networks": ["10.0.0.0/8"]}]})
    DET = HeuristicDetectors(zone_map=zones)
    parser, count, seen = sources.DnsmasqLogParser(), collections.Counter(), set()
    for n in range(*span):
        try:
            kind, verdict, digest = one(n, parser)
        except Exception as exc:  # noqa: BLE001 - a crash is a result here
            count["any", f"crash {type(exc).__name__}: {str(exc)[:60]}", n] += 1
            continue
        seen.add(digest)
        count[kind, verdict, "" if verdict == "right" else n] += 1
    return count, seen
