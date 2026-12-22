#!/usr/bin/env python3
"""Synthetic home / small-office flow benchmark: benign traffic, drifts and attacks.

Deterministic for a given seed and call sequence. Clock is treated as local time.
"""
import heapq
import math
import random

GATEWAY = "192.0.2.1"
EXT_DNS = "203.0.113.53"
_WINDOW = 60.0

ATTACKS = ("port_scan", "host_sweep", "slow_scan", "beacon", "beacon_odd_port", "exfil_bulk",
           "exfil_slow", "dns_tunnel", "brute_force", "lateral", "iot_botnet", "crypto_miner",
           "ddos_out")
DRIFTS = ("new_app", "new_device", "work_from_home", "backup", "isp_change")

_HOURS = [.2, .12, .08, .08, .08, .15, .45, .9, 1.2, 1.2, 1.15, 1.2,
          1.3, 1.2, 1.15, 1.2, 1.3, 1.5, 1.8, 2.0, 1.9, 1.5, .9, .45]
_MEAN = sum(_HOURS) / 24
DIURNAL = [h / _MEAN for h in _HOURS]

_ROLES = ("laptop", "phone", "laptop", "phone", "tv", "console", "camera", "thermostat",
          "nas", "printer", "server")
_EXTRA = ("laptop", "phone", "laptop", "phone", "tv", "camera")
_IOT = ("camera", "thermostat", "tv", "printer")
_SHARE = {"laptop": 10, "phone": 6, "tv": 3, "console": 3, "camera": .3, "thermostat": .1,
          "nas": 1.5, "printer": .2, "server": 3}
_MIX = {
    "laptop": dict(web=50, social=8, cloud=8, call=4, stream=5, mail=8, upload=.6, update=.7,
                   ssh=2, smb=5, printjob=.6, rare=7, ping=1, torrent=.8, rdp=.4, discover=.3),
    "phone": dict(web=45, social=25, mail=8, stream=8, call=3, cloud=6, upload=.4, update=.5,
                  rare=4, discover=.2),
    "tv": dict(stream=60, web=10, update=.6, rare=2, discover=1),
    "console": dict(game=40, stream=20, web=10, update=1.5, call=3, rare=2),
    "camera": dict(web=5, update=.3, ping=2, rare=1),
    "thermostat": dict(web=2, update=.2, ping=1),
    "nas": dict(cloud=30, update=2, web=10, torrent=5, upload=1, rare=3),
    "printer": dict(web=3, update=.5, discover=4),
    "server": dict(web=20, update=3, mail=10, inbound=30, ssh=2, rare=8, upload=.5),
}
# app: (domains, proto, port, app_proto, up mu, up sigma, down mu, down sigma, age mu)
_APPS = {
    "web": (60, "TCP", 443, "tls", 7.6, 1.1, 10.0, 1.7, 2.0),
    "social": (8, "TCP", 443, "tls", 8.0, 1.2, 10.8, 1.6, 2.8),
    "cloud": (5, "TCP", 443, "tls", 9.0, 1.9, 9.5, 1.9, 3.0),
    "mail": (3, "TCP", 993, "tls", 7.5, 1.0, 9.0, 1.6, 3.5),
    "stream": (8, "TCP", 443, "tls", 8.6, .8, 14.6, 1.3, 4.0),
    "upload": (4, "TCP", 443, "tls", 15.5, 1.8, 10.0, 1.0, 4.2),
    "update": (6, "TCP", 443, "tls", 8.0, .8, 15.0, 1.9, 3.5),
    "call": (3, "UDP", 3478, "stun", 15.0, 1.1, 15.0, 1.1, 6.4),
    "game": (4, "UDP", 0, "", 11.0, 1.4, 11.8, 1.4, 4.8),
    "backup": (1, "TCP", 443, "tls", 18.5, 1.0, 11.0, .8, 6.0),
    "newapp": (2, "TCP", 8443, "tls", 10.0, 1.6, 11.0, 1.6, 4.0),
}


def _rare_ip(rng):
    # One long-tail address source for benign and attack traffic, so the family is no giveaway.
    r = rng.random()
    if r < .01:  # few IPv4: the documentation ranges are so small that devices would share servers
        return f"198.51.100.{rng.randrange(1, 255)}"
    if r < .02:
        return f"203.0.113.{rng.randrange(60, 255)}"
    return f"2001:db8:{rng.randrange(1, 65536):x}::{rng.randrange(1, 65536):x}"


def _flow(ts, src, sport, dst, dport, proto, app, up, down, age, pu=0, pd=None):
    up, down = int(up), int(down)
    ev = {"event_type": "flow", "timestamp": ts, "src_ip": src, "src_port": sport,
          "dest_ip": dst, "dest_port": dport, "proto": proto,
          "flow": {"pkts_toserver": pu or 2 + up // 1300 + down // 5000,
                   "pkts_toclient": (2 + down // 1300 + up // 5000) if pd is None else pd,
                   "bytes_toserver": up, "bytes_toclient": down, "age": int(age)}}
    if app:
        ev["app_proto"] = app
    return ev


def _dns(ts, src, sport, kind, name, rrtype="A", rcode=None):
    d = {"type": kind, "rrname": name, "rrtype": rrtype}
    if rcode:
        d["rcode"] = rcode
    return {"event_type": "dns", "timestamp": ts, "src_ip": src, "src_port": sport,
            "dest_port": 53, "proto": "UDP", "dns": d}


def _label(rng, n):
    return "".join(rng.choices("abcdefghijklmnopqrstuvwxyz234567", k=n))


def _poisson(rng, lam):
    limit, k, p = math.exp(-lam), 0, rng.random()
    while p > limit:
        k += 1
        p *= rng.random()
    return k


class FlowSim:
    def __init__(self, seed=1, hosts=20, start_ts=1_750_000_000.0):
        self.seed = seed
        self.rng = random.Random(f"{seed}:benign")
        self.t = float(start_ts)
        self.drifts = set()
        self.hosts = []
        self.pending = []
        self.seq = 0
        self.calls = 0
        self.services = {}
        for app, spec in _APPS.items():
            self.services[app] = [self._service(app, i) for i in range(spec[0])]
        for i in range(hosts):
            self._add_host(_ROLES[i] if i < len(_ROLES) else _EXTRA[i % len(_EXTRA)])

    def _lan(self, n, near=None):
        """Address n of the local network that the address near is in."""
        return f"192.0.2.{n}"

    def _inside(self, ip):
        return ip.startswith("192.0.2.")

    def _service(self, app, i):
        r = self.rng
        name = f"{app}{i}.{r.choice(('example.com', 'example.net', 'example.org'))}"
        ips = [f"{r.choice(('198.51.100', '203.0.113'))}.{r.randrange(1, 50)}"
               for _ in range(r.randrange(1, 6))]
        return name, ips

    def _add_host(self, role):
        r = self.rng
        h = {"ip": self._lan(10 + len(self.hosts)), "role": role, "busy": 1.0, "until": 0.0,
             "share": _SHARE[role] * r.lognormvariate(0, .4), "timers": {},
             "apps": list(_MIX[role]), "weights": list(_MIX[role].values())}
        # [next fire, period, jitter in seconds]
        timers = {"ntp": (r.choice((1024, 2048, 3600)), 5), "mdns": (r.uniform(90, 900), 20)}
        if role == "thermostat":
            timers["checkin"] = (r.choice((60, 120, 300)), .4)
        elif role == "camera":
            timers["video"] = (r.uniform(25, 60), 2)
            timers["checkin"] = (30, 1)
        elif role in ("phone", "tv"):
            timers["checkin"] = (r.uniform(200, 900), 60)
        elif role == "server":
            timers["monitor"] = (600, 3)
        for k, (period, jit) in timers.items():
            h["timers"][k] = [self.t + r.uniform(0, period), period, jit]
        h["cloud"] = r.randrange(5)
        self.hosts.append(h)

    def drift(self, kind):
        if kind not in DRIFTS:
            raise ValueError(f"unknown drift: {kind}")
        if kind in self.drifts:
            return
        self.drifts.add(kind)
        r = self.rng
        if kind == "new_app":
            for h in self.hosts:
                if h["role"] in ("laptop", "phone", "tv") and r.random() < .8:
                    h["apps"].append("newapp")
                    h["weights"].append(sum(h["weights"]) * r.uniform(.08, .2))
        elif kind == "new_device":
            self._add_host("camera")
            self._add_host("laptop")
        elif kind == "isp_change":
            # A new ISP maps CDN names to different edges as well as changing timings.
            for app, lst in self.services.items():
                self.services[app] = [(n, [_rare_ip(r) for _ in ips]) for n, ips in lst]

    # ---- benign ----

    def _emit(self, ev):
        self.seq += 1
        heapq.heappush(self.pending, (ev["timestamp"], self.seq, ev))

    def _conn(self, ts, h, dst, dport, proto, app, up, down, age, **kw):
        r = self.rng
        if "isp_change" in self.drifts and not self._inside(dst):
            age = age * 1.7 + r.expovariate(.5)
        if proto == "TCP" and r.random() < .015:
            up, down, age, app = 60 * r.randrange(1, 4), 60 * r.randrange(0, 2), r.randrange(0, 20), ""
            kw = {"pu": up // 60, "pd": down // 60}
        self._emit(_flow(ts, h["ip"], r.randrange(32768, 61000), dst, dport, proto, app,
                         up, down, age, **kw))

    def _lookup(self, ts, h, name, rrtype="A", nx=False):
        r = self.rng
        sport = r.randrange(32768, 61000)
        resolver = EXT_DNS if h["role"] == "tv" else GATEWAY
        self._emit(_dns(ts, h["ip"], sport, "query", name, rrtype))
        self._emit(_dns(ts + r.uniform(.002, .08), h["ip"], sport, "answer", name, rrtype,
                        "NXDOMAIN" if nx else None))
        self._emit(_flow(ts, h["ip"], sport, resolver, 53, "UDP", "dns",
                         60 + len(name), r.randrange(90, 400), 0, pu=1, pd=1))

    def _service_flow(self, ts, h, app, svc=None):
        r = self.rng
        _, proto, port, aproto, um, us, dm, ds, am = _APPS[app]
        name, ips = svc or r.choice(self.services[app][:1 + int(len(self.services[app]) * r.random() ** 2)])
        up = min(r.lognormvariate(um, us), 3e9)
        down = min(r.lognormvariate(dm, ds), 5e9)
        if app == "call":
            down = up * r.uniform(.8, 1.2)
        self._conn(ts, h, r.choice(ips), port or r.randrange(27000, 27050), proto, aproto,
                   up, down, r.lognormvariate(am, .9))
        return name

    def _action(self, ts, h, app):
        r = self.rng
        lan = self.hosts
        if app in ("web", "social", "stream", "update"):
            name = r.choice(self.services[app])
            if r.random() < .45:
                sub = _label(r, r.randrange(12, 40)) + "." if r.random() < .08 else ""
                self._lookup(ts, h, sub + name[0], r.choice(("A", "A", "AAAA", "HTTPS")))
            # Page loads fan out; updates arrive as a burst of large downloads.
            n = r.randrange(3, 12) if app == "update" else 1 + min(int(r.paretovariate(1.4)), 12) // 2
            for _ in range(n):
                self._service_flow(ts + r.uniform(.05, 4), h, app, name)
        elif app in ("cloud", "mail", "upload", "call", "newapp"):
            svc = self.services[app][h["cloud"] % len(self.services[app])]
            if r.random() < .25:
                self._lookup(ts, h, svc[0])
            self._service_flow(ts + .1, h, app, svc)
        elif app == "game":
            for _ in range(r.randrange(2, 12)):
                if r.random() < .5:
                    self._service_flow(ts + r.uniform(0, 8), h, "game")
                else:
                    self._conn(ts + r.uniform(0, 8), h, _rare_ip(r), r.randrange(1024, 65535), "UDP", "",
                               r.lognormvariate(10, 1.2), r.lognormvariate(10, 1.2), r.expovariate(1 / 200))
        elif app == "torrent":
            for _ in range(r.randrange(8, 40)):
                dead = r.random() < .35
                self._conn(ts + r.uniform(0, 50), h, _rare_ip(r), r.randrange(1024, 65535),
                           r.choice(("TCP", "UDP")), "" if dead else "bittorrent",
                           120 if dead else r.lognormvariate(10, 2.2),
                           0 if dead else r.lognormvariate(10, 2.5), r.expovariate(1 / 90))
        elif app == "rare":
            name = f"{_label(r, r.randrange(4, 14))}.{r.choice(('example.com', 'example.org', 'test'))}"
            self._lookup(ts, h, name, nx=r.random() < .08)
            port = r.choice((443,) * 14 + (80,) * 3 + (8080, 8443, 0))
            self._conn(ts + .1, h, _rare_ip(r), port or r.randrange(1024, 65535), "TCP",
                       {443: "tls", 80: "http"}.get(port, ""),
                       r.lognormvariate(7.5, 1.4), r.lognormvariate(9.5, 2), r.lognormvariate(2, 1.3))
        elif app in ("ssh", "smb", "printjob", "rdp"):
            want, port, aproto = {"ssh": ("server", 22, "ssh"), "smb": ("nas", 445, "smb"),
                                  "printjob": ("printer", 9100, ""), "rdp": ("laptop", 3389, "rdp")}[app]
            peers = [p["ip"] for p in lan if p["role"] == want and p is not h]
            if peers:
                for i in range(r.choice((1, 1, 1, 2, 5))):
                    self._conn(ts + i * r.uniform(.3, 6), h, r.choice(peers), port, "TCP", aproto,
                               r.lognormvariate(9, 2), r.lognormvariate(9.5, 2.2), r.lognormvariate(3, 1.8))
        elif app == "discover":
            for p in r.sample(lan, min(len(lan), r.randrange(2, 9))):
                port = r.choice((80, 443, 8008, 631, 445))
                self._conn(ts + r.uniform(0, 3), h, p["ip"], port, "TCP", "",
                           r.randrange(120, 600), r.choice((60, 400, 1800)), r.randrange(0, 4))
        elif app == "ping":
            self._emit(_flow(ts, h["ip"], 0, GATEWAY, 0, "ICMP", "", 98, 98, 0, pu=1, pd=1))
        elif app == "inbound":
            port = r.choice((443, 443, 443, 80, 25, 22))
            dead = r.random() < .15
            self._emit(_flow(ts, _rare_ip(r), r.randrange(1024, 65535), h["ip"], port, "TCP",
                             "" if dead else {443: "tls", 80: "http", 25: "smtp", 22: "ssh"}[port],
                             60 if dead else r.lognormvariate(7.5, 1.2),
                             0 if dead else r.lognormvariate(9.5, 1.6), r.lognormvariate(1.5, 1.2)))

    def _timer(self, ts, h, kind):
        r = self.rng
        vendor = f"{h['role']}.iot.example.net"
        ip = f"198.51.100.{200 + _ROLES.index(h['role'])}"
        if kind == "ntp":
            self._conn(ts, h, "203.0.113.55", 123, "UDP", "ntp", 90, 90, 0, pu=1, pd=1)
        elif kind == "mdns":
            self._conn(ts, h, self._lan(255), 5353, "UDP", "dns", r.randrange(80, 500), 0, 0, pd=0)
        elif kind == "checkin":
            if r.random() < .05:
                self._lookup(ts, h, vendor)
            self._conn(ts + .05, h, ip, 8883, "TCP", "mqtt", 420 + r.randrange(24), 310 + r.randrange(16), 1)
        elif kind == "video":
            self._conn(ts, h, ip, 443, "TCP", "tls", r.lognormvariate(14, .35), r.lognormvariate(8, .3),
                       r.uniform(20, 60))
        elif kind == "monitor":
            for i, p in enumerate(self.hosts):
                if p is not h:
                    up = r.random() < .9
                    self._emit(_flow(ts + i * .05, h["ip"], 0, p["ip"], 0, "ICMP", "", 98,
                                     98 if up else 0, 0, pu=1, pd=int(up)))

    def _fill(self, start, end, per_hour):
        r = self.rng
        day = int(start // 86400)
        hour = int(start % 86400 // 3600)
        weekend = (day + 3) % 7 >= 5  # epoch day 0 was a Thursday
        total = sum(h["share"] for h in self.hosts)
        wfh = "work_from_home" in self.drifts and not weekend
        span = end - start
        for h in self.hosts:
            role = h["role"]
            if start >= h["until"]:
                h["busy"] = min(r.lognormvariate(-.5, 1.0), 8)
                h["until"] = start + r.expovariate(1 / 1500)
            shift = hour
            if role == "tv":
                shift = (hour - 2) % 24
            elif weekend:
                shift = (hour - 1) % 24
            level = DIURNAL[shift]
            if role in ("server", "nas", "camera", "thermostat", "printer"):
                level = .6 + .4 * level
            elif weekend and 9 <= hour < 23:
                level *= 1.2
            if wfh and role in ("laptop", "phone") and 8 <= hour < 19:
                level *= 2.0 if role == "laptop" else 1.2
            # An action averages several events, hence the divisor.
            lam = per_hour * h["share"] / total * level * h["busy"] * span / 3600 / 6.8
            for _ in range(_poisson(r, lam)):
                app = r.choices(h["apps"], h["weights"])[0]
                if wfh and role == "laptop" and 8 <= hour < 19 and r.random() < .08:
                    app = "call"
                self._action(start + r.random() * span, h, app)
            for kind, tm in h["timers"].items():
                while tm[0] < end:
                    if tm[0] >= start:
                        self._timer(tm[0], h, kind)
                    tm[0] += max(1.0, tm[1] + r.uniform(-tm[2], tm[2]))
            if "backup" in self.drifts and 1 <= hour < 3 and role in ("nas", "laptop"):
                for _ in range(_poisson(r, span / (240 if role == "nas" else 1500))):
                    self._service_flow(start + r.random() * span, h, "backup")

    def benign(self, hours, *, flows_per_hour=1500):
        end = self.t + hours * 3600
        pending = self.pending
        while self.t < end:
            stop = min(end, self.t + _WINDOW)
            self._fill(self.t, stop, flows_per_hour)
            self.t = stop
            while pending and pending[0][0] < stop:
                yield heapq.heappop(pending)[2], "benign"

    # ---- attacks ----

    def _attack(self, name, start, end, rng, source=None):
        """Yield one attack's events in timestamp order over [start, end)."""
        r = rng
        hosts = self.hosts
        pool = hosts
        if name in ("lateral", "iot_botnet"):
            pool = [h for h in hosts if h["role"] in _IOT] or hosts
        elif name not in ("exfil_bulk", "exfil_slow", "ddos_out"):
            pool = [h for h in hosts if h["role"] not in ("printer", "thermostat")] or hosts
        srcs = [source] if source else [h["ip"] for h in r.sample(pool, 1 if r.random() < .7 else min(2, len(pool)))]
        peers = [h["ip"] for h in hosts if h["ip"] not in srcs] or [GATEWAY]
        dst = _rare_ip(r)
        victim = r.choice(peers)

        def f(ts, d, port, proto="TCP", app="", up=60, down=0, age=0, **kw):
            return _flow(ts, r.choice(srcs), r.randrange(32768, 61000), d, port, proto, app, up, down, age, **kw)

        def probe(ts, d, port, open_p):
            x = r.random()
            if x < open_p:
                return f(ts, d, port, up=r.randrange(160, 420), down=r.randrange(60, 600), age=r.randrange(0, 3),
                         pu=r.randrange(3, 6), pd=r.randrange(2, 4))
            closed = x < .6
            return f(ts, d, port, up=60 if closed else 120, down=54 if closed else 0,
                     pu=1 if closed else 2, pd=int(closed))

        def paced(mean, spread=.6):
            t = start + r.uniform(0, min(mean, (end - start) / 10))
            while t < end:
                yield t
                t += mean * r.uniform(1 - spread, 1 + spread)

        def bursts(every, size, gap):
            for t0 in paced(every, .4):
                t = t0
                for _ in range(r.randrange(*size)):
                    if t >= end:
                        return
                    yield t
                    t += r.expovariate(1 / gap)
                    if t > t0 + every * .5:
                        break

        common = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306,
                  3389, 5432, 5900, 6379, 8000, 8080, 8443, 9100, 27017]
        if name in ("port_scan", "slow_scan"):
            ports = common + r.sample(range(1, 10000), 300)
            r.shuffle(ports)
            times = paced(210, .5) if name == "slow_scan" else bursts(2400, (10, 35), r.uniform(.4, 4))
            for i, t in enumerate(times):
                yield probe(t, victim, ports[i % len(ports)], .08)
        elif name == "host_sweep":
            port = r.choice((22, 445, 3389, 80))
            order = r.sample(range(1, 255), 254)
            for i, t in enumerate(bursts(2400, (10, 40), r.uniform(.5, 5))):
                d = self._lan(order[i % 254], srcs[0])
                yield probe(t, d, port, .15 if d in peers else 0)
        elif name in ("beacon", "beacon_odd_port"):
            port = 443 if name == "beacon" else r.choice((4444, 8081, 8444, 9001, r.randrange(1024, 50000)))
            base_up, base_down = r.randrange(500, 1800), r.randrange(300, 2500)
            host = f"{_label(r, 8)}.example.org"
            for t in paced(r.uniform(60, 420), .25):
                if r.random() < .03:
                    sport = r.randrange(32768, 61000)
                    yield _dns(t - min(t - start, .05), srcs[0], sport, "query", host)
                tasked = 12 if r.random() < .06 else 1
                yield f(t, dst, port, app="tls", up=base_up * r.uniform(.85, 1.2) * tasked,
                        down=base_down * r.uniform(.8, 1.3) * tasked, age=r.randrange(0, 8))
        elif name == "exfil_bulk":
            for t in paced(1200, .4):
                up = r.lognormvariate(17, .9)
                yield f(t, dst, 443, app="tls", up=up, down=up * r.uniform(.002, .01), age=up / r.uniform(1e6, 8e6))
        elif name == "exfil_slow":
            dsts = [dst, _rare_ip(r)]
            for t in paced(r.uniform(150, 400), .7):
                yield f(t, r.choice(dsts), 443, app="tls", up=r.lognormvariate(11.2, .7),
                        down=r.lognormvariate(8, .6), age=r.lognormvariate(1.5, .8))
        elif name == "dns_tunnel":
            zone = f"{_label(r, 6)}.example.net"
            for t in paced(40, .9):
                labels = ".".join(_label(r, r.randrange(24, 60)) for _ in range(r.choice((1, 1, 2, 3))))
                sport = r.randrange(32768, 61000)
                yield _dns(t, srcs[0], sport, "query", f"{labels}.{zone}", r.choice(("TXT", "TXT", "CNAME", "A", "NULL")))
                yield _flow(t, srcs[0], sport, dst, 53, "UDP", "dns", 90 + len(labels),
                            r.randrange(110, 700), r.randrange(0, 2), pu=1, pd=1)
        elif name == "brute_force":
            port, app = r.choice(((22, "ssh"), (3389, "rdp")))
            for t in bursts(2400, (10, 50), r.uniform(1.5, 8)):
                yield f(t, victim, port, app=app, up=r.lognormvariate(7.7, .2), down=r.lognormvariate(7.9, .2),
                        age=r.randrange(1, 7))
        elif name == "lateral":
            for t in paced(420, .9):
                port, app = r.choice(((445, "smb"), (445, "smb"), (22, "ssh"), (3389, "rdp")))
                d = r.choice(peers)
                if r.random() < .5:
                    yield probe(t, d, port, 0)
                else:
                    yield f(t, d, port, app=app, up=r.lognormvariate(9, 1.4), down=r.lognormvariate(8.8, 1.4),
                            age=r.lognormvariate(2, 1.2))
        elif name == "iot_botnet":
            c2_port = r.choice((48101, 6667, 5555, r.randrange(1024, 50000)))
            next_c2 = start
            for t in paced(30, .9):
                if t >= next_c2:
                    yield f(t, dst, c2_port, up=r.randrange(150, 600), down=r.randrange(100, 500), age=r.randrange(30, 200))
                    next_c2 = t + r.uniform(60, 180)
                yield probe(t, _rare_ip(r), 23 if r.random() < .9 else 2323, .02)
        elif name == "crypto_miner":
            port = r.choice((3333, 4444, 5555, 14444))
            for t in paced(360, .5):
                age = r.uniform(240, 900)
                yield f(t, dst, port, up=age * r.uniform(15, 45), down=age * r.uniform(40, 90), age=age)
        elif name == "ddos_out":
            proto, port = r.choice((("UDP", 53), ("UDP", 443), ("TCP", 80), ("TCP", 443)))
            size = r.choice((60, 120, 512, 1200))
            for t in bursts(1800, (300, 1200), .03):
                n = r.randrange(1, 40)
                yield f(t, dst, port, proto, up=size * n, down=0, pu=n, pd=0)
        else:
            raise ValueError(f"unknown attack: {name}")

    def _attack_rng(self, name):
        # Own stream per attack and call, so adding an attack leaves benign traffic unchanged.
        self.calls += 1
        return random.Random(f"{self.seed}:{name}:{self.calls}")

    def mix(self, hours, attacks, *, flows_per_hour=1500):
        unknown = set(attacks) - set(ATTACKS)
        if unknown:
            raise ValueError(f"unknown attacks: {sorted(unknown)}")
        start, end = self.t, self.t + hours * 3600
        streams = [self.benign(hours, flows_per_hour=flows_per_hour)]
        for name in attacks:
            streams.append(((ev, name) for ev in self._attack(name, start, end, self._attack_rng(name))))
        yield from heapq.merge(*streams, key=lambda x: x[0]["timestamp"])

    def poison(self, hours, target="exfil_slow", *, flows_per_hour=1500):
        if target not in ATTACKS:
            raise ValueError(f"unknown attack: {target}")
        start, end = self.t, self.t + hours * 3600
        final = max(start, end - 3600)
        r = self._attack_rng("poison")
        pool = [h for h in self.hosts if h["role"] in _IOT] if target in ("lateral", "iot_botnet") else \
            [h for h in self.hosts if h["role"] in ("laptop", "nas", "server")]
        src = r.choice(pool or self.hosts)["ip"]
        normal = [ip for _, ips in self.services["web"][:5] for ip in ips]

        def ramp():
            for ev in self._attack(target, start, end, r, source=src):
                ts = ev["timestamp"]
                if ts >= final:
                    yield ev, target
                    continue
                p = (ts - start) / (final - start)
                if r.random() > .25 + .75 * p:
                    continue
                if ev["event_type"] == "flow":
                    # Sizes move geometrically from ordinary web flows to the attack's shape.
                    fl = ev["flow"]
                    for key, mu in (("bytes_toserver", 7.6), ("bytes_toclient", 10.0), ("age", 2.0),
                                    ("pkts_toserver", 2.3), ("pkts_toclient", 2.3)):
                        base = r.lognormvariate(mu, .8)
                        fl[key] = int(round(base ** (1 - p) * fl[key] ** p)) if fl[key] else \
                            (0 if r.random() < p else int(base))
                    if r.random() > p:
                        ev.update(dest_ip=r.choice(normal), dest_port=443, proto="TCP", app_proto="tls")
                elif r.random() > p:
                    ev["dns"]["rrname"] = self.services["web"][r.randrange(8)][0]
                    ev["dns"]["rrtype"] = "A"
                yield ev, "poison_ramp"

        yield from heapq.merge(self.benign(hours, flows_per_hour=flows_per_hour), ramp(),
                               key=lambda x: x[0]["timestamp"])


def _self_check():
    import collections
    import ipaddress
    import itertools
    import time

    nets = [ipaddress.ip_network(n) for n in
            ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
    seen = set()
    last = [0.0]

    def check(stream):
        counts = collections.Counter()
        for ev, label in stream:
            assert ev["timestamp"] >= last[0], "timestamps went backwards"
            last[0] = ev["timestamp"]
            seen.add(ev["src_ip"])
            seen.add(ev.get("dest_ip", GATEWAY))
            counts[label] += 1
        return counts

    sim = FlowSim(seed=1)
    check(sim.benign(1))
    check(sim.mix(1, ["beacon"]))
    check(sim.benign(1))
    for kind in DRIFTS:
        sim.drift(kind)
        assert check(sim.benign(2))["benign"] > 0, kind
    check(sim.benign(24))
    for target in ATTACKS:
        c = check(sim.poison(3, target))
        assert c["poison_ramp"] > 0 and c[target] > 0, (target, c)

    print("attack counts, 6 h (attack / total):")
    # Day start and a night start, since the benign volume is lowest at night.
    for start in (1_750_000_000.0, 1_750_000_000.0 + 8 * 3600):
        for name in ATTACKS:
            for seed in (1, 2, 3):
                last[0] = 0.0
                c = check(FlowSim(seed=seed, start_ts=start).mix(6, [name]))
                total = sum(c.values())
                assert c[name] >= 10, (name, seed, c[name])
                assert name == "ddos_out" or c[name] < .4 * total, (name, seed, c[name], total)
                if seed == 1 and start == 1_750_000_000.0:
                    print(f"  {name:16s} {c[name]:6d} / {total}")

    for ip in seen:
        assert any(ipaddress.ip_address(ip) in n for n in nets), f"non-documentation IP {ip}"

    def run():
        s = FlowSim(seed=7)
        return list(itertools.chain(s.mix(1, list(ATTACKS)), s.poison(2)))

    assert run() == run(), "same seed differs"

    s = FlowSim(seed=1)
    t0 = time.perf_counter()
    n = sum(1 for _ in s.benign(48))
    print(f"speed: {n} events, {n / (time.perf_counter() - t0):,.0f} events/s")
    print(f"mean benign rate: {n / 48:,.0f} events/h; OK")


if __name__ == "__main__":
    _self_check()
