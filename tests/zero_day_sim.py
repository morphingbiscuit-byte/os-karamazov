#!/usr/bin/env python3
"""Simulated attacks that no signature or threat list knows, and ordinary changes that look like them.

Each case is one infected (or merely changed) device on a flow_sim.py network, made from a family and a
number, so the same number always gives the same case. Only connection records are made up; there is no
malware, no payload and no packet is sent. All outside addresses are documentation addresses.

HELD_OUT families were written before the rules in stealth_rules.py and are not used for choosing limits.
"""
import math
import random

from flow_sim import _dns, _flow, _label, _rare_ip

HOUR, DAY = 3600.0, 86400.0
IOT = ("camera", "thermostat", "tv", "printer")
ANY = ("laptop", "phone", "server", "nas", "camera", "tv")

# family: (hours watched after the attack begins, device roles)
TUNED = {
    "slow_beacon": (96, ANY), "jitter_beacon": (24, ANY), "fast_beacon": (6, ANY), "rotating_pool": (48, ANY),
    "new_address_each_call": (48, ANY), "common_service_c2": (48, ANY), "connect_back": (24, ("server", "nas", "camera")),
    "iot_implant": (24, IOT), "spread_upload": (24, ("laptop", "server", "nas")), "slow_upload": (72, ANY),
    "slow_dns": (48, ANY), "single_upload": (6, ANY), "lan_creep": (24, ANY), "slow_outside_scan": (24, IOT),
}
HELD_OUT = {
    "dead_drop": (72, ANY), "office_hours_beacon": (96, ("laptop", "phone")), "proxyware": (24, ("tv", "phone", "laptop", "camera")),
    "long_poll": (24, ANY), "miner_on_443": (24, ("server", "nas", "laptop", "camera")),
    "ransom_staging": (24, ("laptop", "server")), "p2p_bot": (24, ("camera", "tv", "nas", "laptop")),
    "daily_wake": (120, ANY),
}
ATTACKS = {**TUNED, **HELD_OUT}
# Ordinary changes that resemble the attacks above.
TUNED_LOOKALIKES = {
    "app_heartbeat": (48, ("laptop", "phone")), "agent_tools": (48, ("laptop",)), "firmware_download": (24, IOT),
    "vendor_moved": (48, ("camera", "thermostat")), "new_backup": (48, ("nas", "server")), "video_upload": (24, ("laptop", "phone")),
    "partner_callback": (48, ("server",)), "peer_to_peer": (24, ("laptop", "console", "nas")),
}
HELD_OUT_LOOKALIKES = {
    "work_vpn": (72, ("laptop",)), "browsing_spree": (24, ("laptop", "phone")), "long_cdn_names": (48, ("laptop", "phone", "tv")),
    "holiday_streaming": (48, ("tv", "phone")),
}
LOOKALIKES = {**TUNED_LOOKALIKES, **HELD_OUT_LOOKALIKES}
FAMILIES = {**ATTACKS, **LOOKALIKES}
MAX_HOURS = max(h for h, _ in FAMILIES.values())


class Case:
    FAMILIES = FAMILIES

    def __init__(self, sim, family, number):
        self.family, self.number = family, number
        self.rng = r = random.Random(f"zero-day:{sim.seed}:{family}:{number}")
        hours, roles = self.FAMILIES[family]
        self.host = r.choice([h for h in sim.hosts if h["role"] in roles])
        self.sim, self.src = sim, self.host["ip"]
        self.start = sim.t + r.uniform(0, 4 * HOUR)
        self.end = sim.t + hours * HOUR
        self.params = {}
        self.sizes = r.randrange(250, 4000), r.randrange(120, 6000)
        self.wobble = r.choice((0.0, 0.03, 0.1, 0.25))

    def events(self):
        """This case's records in the order in which they begin."""
        return sorted(getattr(self, "_" + self.family)(), key=lambda ev: ev["timestamp"])

    # Pieces -----------------------------------------------------------------------------------

    def _p(self, **params):
        """What makes this case different; the benchmark checks that no two are alike."""
        self.params.update(params)
        return params.values() if len(params) > 1 else next(iter(params.values()))

    def _log(self, low, high):
        return math.exp(self.rng.uniform(math.log(low), math.log(high)))

    def _to(self, ts, dst, port=443, proto="TCP", app=None, up=None, down=None, age=1, **kw):
        r, w = self.rng, self.wobble
        app = {80: "http", 8080: "http", 445: "smb", 22: "ssh", 3389: "rdp"}.get(port, "tls") if app is None else app
        up = self.sizes[0] * r.uniform(1 - w, 1 + w) if up is None else up
        down = self.sizes[1] * r.uniform(1 - w, 1 + w) if down is None else down
        return _flow(ts, self.src, r.randrange(32768, 61000), dst, port, proto, app, up + 300, down + 200, age, **kw)

    def _failed(self, ts, dst, port, proto="TCP"):
        return _flow(ts, self.src, self.rng.randrange(32768, 61000), dst, port, proto, "", 60, 0, 0, pu=1, pd=0)

    def _calls(self, every, jitter, start=None, end=None):
        """Cobalt-Strike-style timing: the sleep time, shortened at random by up to the jitter."""
        r, t = self.rng, start or self.start
        while t < (end or self.end):
            yield t
            t += max(1.0, every * (r.expovariate(1) if jitter > 1 else 1 - jitter * r.random()))

    def _port(self):
        return self.rng.choice((443, 443, 443, 80, 8443, 8080, 4443))

    def _common(self):
        r = self.rng
        return r.choice(r.choice(self.sim.services[r.choice(("cloud", "social", "web"))])[1])

    # Attacks used while the rules were written ---------------------------------------------------

    def _slow_beacon(self):
        every, jitter = self._p(every=self._log(1 * HOUR, 12 * HOUR), jitter=self.rng.uniform(0, 0.4))
        dst, port = _rare_ip(self.rng), self._port()
        return [self._to(t, dst, port) for t in self._calls(every, jitter)]

    def _jitter_beacon(self):
        every, jitter = self._p(every=self._log(60, HOUR), jitter=self.rng.choice((self.rng.uniform(0.5, 1), 2)))
        dst, port = _rare_ip(self.rng), self._port()
        return [self._to(t, dst, port) for t in self._calls(every, jitter)]

    def _fast_beacon(self):
        every, jitter = self._p(every=self._log(3, 19), jitter=self.rng.uniform(0, 0.5))
        dst, port, stop = _rare_ip(self.rng), self._port(), self.start + self._log(0.5 * HOUR, 2 * HOUR)
        return [self._to(t, dst, port, age=0) for t in self._calls(every, jitter, end=stop)]

    def _rotating_pool(self):
        every, jitter, size = self._p(every=self._log(120, 2 * HOUR), jitter=self.rng.uniform(0, 0.6), pool=self.rng.randrange(3, 40))
        pool, port = [_rare_ip(self.rng) for _ in range(size)], self._port()
        return [self._to(t, self.rng.choice(pool), port) for t in self._calls(every, jitter)]

    def _new_address_each_call(self):
        every, jitter = self._p(every=self._log(300, 2 * HOUR), jitter=self.rng.uniform(0, 0.6))
        port = self._port()
        return [self._to(t, _rare_ip(self.rng), port) for t in self._calls(every, jitter)]

    def _common_service_c2(self):
        every, jitter = self._p(every=self._log(120, 4 * HOUR), jitter=self.rng.uniform(0, 0.8))
        dst = self._common()
        return [self._to(t, dst) for t in self._calls(every, jitter)]

    def _connect_back(self):
        r = self.rng
        delay, stay, back = self._p(delay=self._log(1, 600), stay=self._log(30, 3 * HOUR), back=r.random() < 0.6)
        outside = _rare_ip(r)
        out = [_flow(self.start, outside, r.randrange(1024, 65535), self.src, r.choice((80, 8080)), "TCP", "http",
                     r.randrange(600, 9000), r.randrange(200, 3000), r.randrange(0, 3))]
        dst, port = outside if back else _rare_ip(r), r.choice((443, 80, 4444, 9001, r.randrange(1024, 60000)))
        out.append(self._to(self.start + 4 + delay, dst, port, app="", up=stay * r.uniform(5, 200), down=stay * r.uniform(5, 100), age=stay))
        for t in self._calls(r.uniform(1, 6) * HOUR, 0.5, start=self.start + stay + delay + 60):
            out.append(self._to(t, dst, port, app="", up=self._log(500, 1e5), down=self._log(500, 1e4), age=self._log(5, 900)))
        return out

    def _iot_implant(self):
        r = self.rng
        size, calls = self._p(payload=self._log(5e4, 3e6), calls=r.randrange(3, 20))
        dst, port = _rare_ip(r), self._port()
        out = [self._to(self.start, _rare_ip(r), r.choice((80, 443, 8080)), up=300, down=size, age=r.randrange(1, 9))]
        return out + [self._to(r.uniform(self.start + 60, self.end), dst, port) for _ in range(calls)]

    def _spread_upload(self):
        r = self.rng
        total, count, span = self._p(total=self._log(5e6, 5e8), addresses=r.randrange(6, 40), span=self._log(1, 12) * HOUR)
        out = []
        for _ in range(count):
            dst, part = _rare_ip(r), total / count * r.uniform(0.6, 1.4)
            for _ in range(n := r.randrange(1, 4)):
                out.append(self._to(self.start + r.uniform(0, span), dst, up=part / n, down=part / n * r.uniform(0.002, 0.03), age=part / n / 1e6))
        return out

    def _slow_upload(self):
        size, every = self._p(chunk=self._log(2e4, 3e5), every=self._log(600, 2 * HOUR))
        dst = _rare_ip(self.rng)
        return [self._to(t, dst, up=size * self.rng.uniform(0.7, 1.3), down=self._log(300, 3000)) for t in self._calls(every, 0.5)]

    def _slow_dns(self):
        r = self.rng
        every, length = self._p(every=self._log(120, 1800), length=r.randrange(18, 60))
        zone = f"{_label(r, r.randrange(5, 12))}.test"
        return [_dns(t, self.src, r.randrange(32768, 61000), "query", f"{_label(r, length)}.{zone}", r.choice(("A", "TXT", "CNAME")))
                for t in self._calls(every, 0.5)]

    def _single_upload(self):
        size, parts = self._p(size=self._log(3e6, 3e8), parts=self.rng.randrange(1, 4))
        dst = _rare_ip(self.rng)
        return [self._to(self.start + 40 * i, dst, up=size / parts, down=size / parts * self.rng.uniform(0.001, 0.02),
                         age=size / parts / self._log(5e5, 1e7)) for i in range(parts)]

    def _lan_creep(self):
        r = self.rng
        every, targets = self._p(every=self._log(300, 3 * HOUR), targets=r.randrange(2, 9))
        others = [h["ip"] for h in self.sim.hosts if h is not self.host]
        port = r.choice((445, 22, 3389, 80, 8080, 5985))
        out = []
        for t, dst in zip(self._calls(every, 0.5), r.sample(others, targets)):
            out.append(self._to(t, dst, port, age=2) if r.random() < 0.6 else self._failed(t, dst, port))
            if r.random() < 0.5:
                out.append(self._to(t + 30, dst, port, up=self._log(1e3, 1e6), age=20))
        return out

    def _slow_outside_scan(self):
        every, port = self._p(every=self._log(60, 1200), port=self.rng.choice((23, 2323, 80, 8080, 22, 7547, 5555)))
        return [self._failed(t, _rare_ip(self.rng), port) if self.rng.random() < 0.95 else self._to(t, _rare_ip(self.rng), port, app="")
                for t in self._calls(every, 0.6)]

    # Held-out attacks ------------------------------------------------------------------------------

    def _dead_drop(self):
        r = self.rng
        poll, every = self._p(poll=self._log(1800, 4 * HOUR), every=self._log(900, 3 * HOUR))
        site = self._common()
        out = [self._to(t, site) for t in self._calls(poll, 0.3)]
        day = self.start
        while day < self.end:
            dst, day = _rare_ip(r), day + r.uniform(0.6, 1.2) * DAY
            out += [self._to(t, dst) for t in self._calls(every, 0.5, start=day - DAY / 2, end=min(day, self.end))]
        return [e for e in out if self.start <= e["timestamp"] < self.end]

    def _office_hours_beacon(self):
        every, spread = self._p(every=self._log(300, 2 * HOUR), spread=self.rng.uniform(0.2, 1.0))
        dst, port, t, out = _rare_ip(self.rng), self._port(), self.start, []
        while t < self.end:
            if 8 <= t % DAY / HOUR < 18:
                out.append(self._to(t, dst, port))
            t += every * self.rng.lognormvariate(0, spread)
        return out

    def _proxyware(self):
        r = self.rng
        rate, control = self._p(per_hour=self._log(3, 80), control=r.randrange(1024, 60000))
        hub = _rare_ip(r)
        out = [self._to(t, hub, control, app="", age=r.uniform(60, 600)) for t in self._calls(900, 0.3)]
        for t in self._calls(HOUR / rate, 2):
            size = self._log(2e3, 3e6)
            out.append(self._to(t, _rare_ip(r), r.choice((443, 443, 80)), up=size * r.uniform(0.02, 1), down=size, age=self._log(1, 60)))
        return out

    def _long_poll(self):
        hold, gap = self._p(hold=self._log(1200, 3 * HOUR), gap=self._log(1, 300))
        dst, t, out = _rare_ip(self.rng), self.start, []
        while t < self.end:
            stay = hold * self.rng.uniform(0.7, 1.1)
            out.append(self._to(t, dst, up=stay * self.rng.uniform(1, 5), down=stay * self.rng.uniform(1, 5), age=stay))
            t += stay + gap
        return out

    def _miner_on_443(self):
        stay, rate = self._p(stay=self._log(600, 6 * HOUR), rate=self.rng.uniform(15, 90))
        pools, t, out = [_rare_ip(self.rng) for _ in range(self.rng.randrange(1, 4))], self.start, []
        while t < self.end:
            age = stay * self.rng.uniform(0.5, 1.5)
            out.append(self._to(t, self.rng.choice(pools), up=age * rate * 0.6, down=age * rate, age=age))
            t += age + self.rng.uniform(1, 30)
        return out

    def _ransom_staging(self):
        r = self.rng
        files, sent, drops = self._p(files=r.randrange(5, 80), sent=self._log(1e7, 5e8), drops=r.randrange(3, 9))
        shares = [h["ip"] for h in self.sim.hosts if h["role"] in ("nas", "server", "laptop") and h is not self.host]
        out = [self._to(self.start + i * r.uniform(5, 60), r.choice(shares), 445, app="smb", up=5000, down=self._log(1e5, 5e7), age=5)
               for i in range(files)]
        later = self.start + 2 * HOUR
        for _ in range(drops):
            dst = _rare_ip(r)
            out.append(self._to(later + r.uniform(0, 4 * HOUR), dst, up=sent / drops, down=sent / drops * 0.01, age=sent / drops / 3e6))
        return out

    def _p2p_bot(self):
        r = self.rng
        peers, every = self._p(peers=r.randrange(8, 60), every=self._log(60, 1200))
        table = [(_rare_ip(r), r.randrange(1024, 65535)) for _ in range(peers)]
        out = []
        for t in self._calls(every, 0.4):
            dst, port = r.choice(table)
            out.append(self._to(t, dst, port, "UDP", "", up=r.randrange(80, 300), down=r.randrange(80, 300))
                       if r.random() < 0.7 else self._failed(t, dst, port, "UDP"))
        return out

    def _daily_wake(self):
        hour, port = self._p(hour=self.rng.uniform(0, 24), port=self._port())
        dst, base = _rare_ip(self.rng), self.start - self.start % DAY + hour * HOUR
        return [self._to(t, dst, port) for d in range(7) if self.start <= (t := base + d * DAY + self.rng.uniform(-900, 900)) < self.end]

    # Ordinary changes ------------------------------------------------------------------------------

    def _awake(self, t):
        return 8 <= t % DAY / HOUR < 23

    def _app_heartbeat(self):
        every, always = self._p(every=self._log(120, 2 * HOUR), always=self.rng.random() < 0.3)
        pool = [_rare_ip(self.rng) for _ in range(self.rng.randrange(1, 5))]
        out = []
        for t in self._calls(every, 0.2):
            if always or self._awake(t):
                out.append(self._to(t, self.rng.choice(pool)))
                if self.rng.random() < 0.2:  # someone uses it
                    out += [self._to(t + i * 5, self.rng.choice(pool), up=self._log(800, 1e5), down=self._log(2e3, 3e6)) for i in range(1, 5)]
        return out

    def _agent_tools(self):
        """Traffic of an automation program that calls remote tools: bursts with log-normal pauses in working hours."""
        pause, hosts = self._p(pause=self._log(20, 900), hosts=self.rng.randrange(1, 6))
        pool, t, out = [_rare_ip(self.rng) for _ in range(hosts)], self.start, []
        while t < self.end:
            if 8 <= t % DAY / HOUR < 19:
                out.append(self._to(t, self.rng.choice(pool), up=self._log(600, 2e4), down=self._log(500, 2e5)))
            t += pause * self.rng.lognormvariate(0, 1)
        return out

    def _firmware_download(self):
        size, parts = self._p(size=self._log(3e6, 1.5e9), parts=self.rng.randrange(1, 6))
        dst = _rare_ip(self.rng)
        return [self._to(self.start + 20 * i, dst, up=size / parts / 60, down=size / parts, age=60) for i in range(parts)]

    def _vendor_moved(self):
        """The maker's service gets a new address; the device keeps calling it in the same way."""
        dst, every = self._p(dst=_rare_ip(self.rng), every=self.rng.choice((60, 120, 300)))
        r = self.rng
        return [_flow(t, self.src, r.randrange(32768, 61000), dst, 8883, "TCP", "mqtt", 420 + r.randrange(24), 310 + r.randrange(16), 1)
                for t in self._calls(every, 0.02)]

    def _new_backup(self):
        size, parts = self._p(size=self._log(1e8, 2e10), parts=self.rng.randrange(4, 60))
        pool = [_rare_ip(self.rng) for _ in range(self.rng.randrange(1, 4))]
        night = self.start - self.start % DAY + DAY + 2 * HOUR
        return [self._to(night + d * DAY + i * 90, self.rng.choice(pool), up=size / parts, down=size / parts * 0.01, age=80)
                for d in range(2) for i in range(parts) if night + d * DAY + i * 90 < self.end]

    def _video_upload(self):
        size, files = self._p(size=self._log(2e7, 2e9), files=self.rng.randrange(1, 5))
        dst = _rare_ip(self.rng)
        return [self._to(self.start + i * 600, dst, up=size / files, down=size / files * 0.01, age=size / files / 3e6) for i in range(files)]

    def _partner_callback(self):
        """A partner's server calls ours, and ours answers on a connection of its own, as web hooks and mail do."""
        every, port = self._p(every=self._log(600, 4 * HOUR), port=self.rng.choice((443, 443, 25)))
        partner, r, out = _rare_ip(self.rng), self.rng, []
        for t in self._calls(every, 0.9):
            out.append(_flow(t, partner, r.randrange(1024, 65535), self.src, port, "TCP", "tls", self._log(800, 2e4), self._log(500, 2e4), 1))
            out.append(self._to(t + r.uniform(2, 60), partner, port, up=self._log(800, 2e4), down=self._log(500, 5e3)))
        return out

    def _peer_to_peer(self):
        r = self.rng
        per_hour, stop = self._p(per_hour=self._log(40, 400), stop=self.start + self._log(1, 10) * HOUR)
        out = []
        for t in self._calls(HOUR / per_hour, 2, end=min(stop, self.end)):
            dst, port, proto = _rare_ip(r), r.randrange(1024, 65535), r.choice(("TCP", "UDP"))
            if r.random() < 0.4:
                out.append(self._failed(t, dst, port, proto))
            elif r.random() < 0.2:
                out.append(_flow(t, dst, port, self.src, 51413, proto, "bittorrent", self._log(500, 1e7), self._log(500, 1e7), 30))
            else:
                out.append(self._to(t, dst, port, proto, "bittorrent", up=self._log(500, 3e7), down=self._log(500, 3e7), age=60))
        return out

    # Held-out ordinary changes -----------------------------------------------------------------------

    def _work_vpn(self):
        dst, stay = self._p(dst=_rare_ip(self.rng), stay=self._log(1200, 4 * HOUR))
        port, proto = self.rng.choice(((443, "TCP"), (51820, "UDP"), (4500, "UDP"), (1194, "UDP")))
        t, out = self.start, []
        while t < self.end:
            age = stay * self.rng.uniform(0.5, 1.5)
            if 8 <= t % DAY / HOUR < 17:
                out.append(self._to(t, dst, port, proto, "", up=age * self._log(200, 2e4), down=age * self._log(1e3, 1e5), age=age))
            t += age + self.rng.uniform(60, 1800)
        return out

    def _browsing_spree(self):
        sites, stay = self._p(sites=self.rng.randrange(40, 400), stay=self._log(1, 6) * HOUR)
        out = []
        for _ in range(sites):
            dst, t = _rare_ip(self.rng), self.start + self.rng.uniform(0, stay)
            out += [self._to(t + i, dst, up=self._log(700, 9000), down=self._log(3e3, 5e6), age=self._log(1, 90)) for i in range(self.rng.randrange(1, 5))]
        return out

    def _long_cdn_names(self):
        every, length = self._p(every=self._log(300, 2 * HOUR), length=self.rng.randrange(12, 34))
        zone, names = f"cdn-{_label(self.rng, 5)}.test", [_label(self.rng, length) for _ in range(self.rng.randrange(3, 25))]
        return [_dns(t, self.src, self.rng.randrange(32768, 61000), "query", f"{self.rng.choice(names)}.{zone}")
                for t in self._calls(every, 0.9) if self._awake(t)]

    def _holiday_streaming(self):
        hosts, sessions = self._p(hosts=self.rng.randrange(3, 20), sessions=self.rng.randrange(10, 120))
        pool = [_rare_ip(self.rng) for _ in range(hosts)]
        times = (self.rng.uniform(self.start, self.end) for _ in range(sessions))
        return [self._to(t, self.rng.choice(pool), up=self._log(3e3, 5e5), down=self._log(1e6, 2e9), age=self._log(60, 7200)) for t in times]
