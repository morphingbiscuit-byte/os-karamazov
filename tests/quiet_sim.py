#!/usr/bin/env python3
"""Simulated bots that take care not to be seen, and ordinary changes that look like them.

The same kinds of behaviour as the "quiet" half of sparring/botnet.py, but as they are on a real network: they go on
for two days, mixed with what the device ordinarily does, and some hide behind a service that is already in use.
Only connection records are made up; nothing is sent, and all outside addresses are documentation addresses.

HELD_OUT families were written before the rules they test and are not used for choosing limits.
"""
from flow_sim import _dns, _label, _rare_ip
from zero_day_sim import ANY, DAY, HOUR, IOT, Case

COMPUTERS = ("laptop", "server", "nas")

# family: (hours watched after the start, device roles)
TUNED = {
    "quiet_pool": (48, ANY), "quiet_miner": (48, ANY), "quiet_passwords": (48, ANY), "quiet_spread": (48, ANY),
    "quiet_dns": (48, ANY), "quiet_spam": (48, ANY), "quiet_peers": (48, ANY), "quiet_worm": (48, ANY),
    "quiet_ports": (48, ANY), "quiet_sweep": (48, ANY), "quiet_flood": (24, ANY), "quiet_dead": (48, ANY),
    "quiet_upload": (48, ANY), "service_calls": (48, ANY), "service_upload": (48, ANY),
}
HELD_OUT = {
    "service_bursts": (48, ANY), "peer_table_tcp": (48, IOT + COMPUTERS), "password_spray": (48, ANY), "short_dns": (48, ANY),
    "service_relay": (48, ANY),
}
TUNED_LOOKALIKES = {
    "home_hub": (48, ("server", "nas")), "scheduled_copy": (48, COMPUTERS), "device_switched_off": (48, ("laptop", "phone", "server")),
    "file_sync": (48, ("laptop", "phone")), "game_night": (48, ("laptop", "phone")), "service_app": (48, ("laptop", "phone", "tv")),
}
HELD_OUT_LOOKALIKES = {
    "own_mail_server": (48, ("server",)), "device_backup": (48, ("laptop",)), "phone_calls": (48, ("phone", "laptop")),
    "service_camera_clips": (48, ("camera",)),
}
ATTACKS, LOOKALIKES = {**TUNED, **HELD_OUT}, {**TUNED_LOOKALIKES, **HELD_OUT_LOOKALIKES}
# Only run when named with --only, so the mix behind the figures published for 2.1 stays as it was.
LATER_ATTACKS = {"irregular_calls": (48, ANY), "irregular_work": (48, ANY)}
LATER_LOOKALIKES = {"nonstop_program": (48, ("laptop", "phone", "tv", "server")), "waking_program": (48, ("laptop", "phone", "tv", "server"))}
FAMILIES = {**ATTACKS, **LOOKALIKES, **LATER_ATTACKS, **LATER_LOOKALIKES}
MAX_HOURS = max(h for h, _ in FAMILIES.values())
LOGIN_PORTS = (22, 23, 445, 3389, 5900)


class QuietCase(Case):
    FAMILIES = FAMILIES

    def _others(self, n=99):
        others = [h["ip"] for h in self.sim.hosts if h is not self.host]
        return self.rng.sample(others, min(n, len(others)))

    def _service(self, *names):
        """The addresses of one service that is in use here."""
        return self.rng.choice(self.sim.services[self.rng.choice(names or ("cloud", "social", "web"))])[1]

    # Attacks used while the rules were written ---------------------------------------------------

    def _quiet_pool(self):
        r = self.rng
        every, jitter, size = self._p(every=self._log(60, 2 * HOUR), jitter=r.uniform(.3, 1), pool=r.randrange(2, 9))
        pool, port = [_rare_ip(r) for _ in range(size)], r.choice((443, 443, 80, 8080, 6667, 4444))
        return [self._to(t, r.choice(pool), port, up=r.randrange(200, 900), down=r.randrange(200, 1500))
                for t in self._calls(every, jitter)]

    def _quiet_miner(self):
        r = self.rng
        stay, every = self._p(stay=self._log(120, 900), every=self._log(1200, 2 * HOUR))
        dst, port = _rare_ip(r), r.choice((443, 3333, 14444, 5555, 45700))
        return [self._to(t, dst, port, app="", up=a * 30, down=a * 60, age=a)
                for t in self._calls(every, .3) for a in (stay * r.uniform(.5, 1.5),)]

    def _quiet_passwords(self):
        r = self.rng
        every, tries, port = self._p(every=self._log(70, 1200), tries=r.randrange(20, 400), port=r.choice(LOGIN_PORTS))
        dst = r.choice(self._others())
        return [self._to(t, dst, port, app="", up=r.uniform(1200, 2200), down=r.uniform(1800, 3200), age=3)
                for t, _ in zip(self._calls(every, .4), range(tries))]

    def _quiet_spread(self):
        r = self.rng
        every, targets = self._p(every=self._log(1800, 4 * HOUR), targets=r.randrange(5, 12))
        port = r.choice((22, 445, 3389, 5985))
        return [self._to(t, d, port, up=self._log(2e3, 1e5), down=9000, age=9) for t, d in zip(self._calls(every, .4), self._others(targets))]

    def _quiet_dns(self):
        r = self.rng
        every, length = self._p(every=self._log(60, 900), length=r.randrange(12, 40))
        zone = f"{_label(r, r.randrange(5, 12))}.test"
        return [_dns(t, self.src, r.randrange(32768, 61000), "query", f"{_label(r, length)}.{zone}", r.choice(("A", "TXT")))
                for t in self._calls(every, .4)]

    def _quiet_spam(self):
        r = self.rng
        every = self._p(every=self._log(200, 2400))
        return [self._to(t, _rare_ip(r), 25, app="smtp", up=self._log(2e3, 3e4), down=400, age=3) if r.random() < .85
                else self._failed(t, _rare_ip(r), 25) for t in self._calls(every, .6)]

    def _quiet_peers(self):
        r = self.rng
        every, known, answer = self._p(every=self._log(120, 900), table=r.randrange(5, 40), answer=r.uniform(.2, .8))
        table, out = [(_rare_ip(r), r.randrange(1024, 65536)) for _ in range(known)], []
        for t in self._calls(every, .6):
            if r.random() < .5:  # a peer it has just heard of
                table[r.randrange(known)] = _rare_ip(r), r.randrange(1024, 65536)
            dst, port = r.choice(table)
            out.append(self._to(t, dst, port, "UDP", "", up=150, down=300) if r.random() < answer else self._failed(t, dst, port, "UDP"))
        return out

    def _quiet_worm(self):
        r = self.rng
        every, port = self._p(every=self._log(300, HOUR), port=r.choice((23, 2323, 22, 445, 7547, 5555, 8291, 37215)))
        return [self._failed(t, _rare_ip(r), port) if r.random() < .95 else self._to(t, _rare_ip(r), port, app="")
                for t in self._calls(every, .6)]

    def _quiet_ports(self):
        r = self.rng
        every, count = self._p(every=self._log(300, HOUR), count=r.randrange(12, 60))
        dst, ports = r.choice(self._others()), r.sample((21, 22, 23, 80, 443, 445, 3389, 5900, 8080, *range(1024, 9999)), count)
        return [self._to(t, dst, p, app="") if r.random() < .05 else self._failed(t, dst, p) for t, p in zip(self._calls(every, .6), ports)]

    def _quiet_sweep(self):
        r = self.rng
        every, count = self._p(every=self._log(300, HOUR), count=r.randrange(12, 60))
        port, used = r.choice((22, 80, 445, 3389, 5900, 8080)), {h["ip"] for h in self.sim.hosts}
        targets = [f"192.0.2.{n}" for n in r.sample(range(2, 255), count)]
        return [self._to(t, d, port, app="") if d in used and r.random() < .4 else self._failed(t, d, port)
                for t, d in zip(self._calls(every, .6), targets) if d != self.src]

    def _quiet_flood(self):
        r = self.rng
        every, size = self._p(every=self._log(1.2, 6), size=r.randrange(60, 1400))
        dst, port, proto = _rare_ip(r), r.choice((80, 443, 123, 25565, 53)), r.choice(("TCP", "UDP"))
        out = []
        for t in self._calls(6 * HOUR, .5):
            out += [{**self._failed(x, dst, port, proto)} for x in self._calls(every, .3, start=t, end=min(self.end, t + every * r.randrange(100, 900)))]
        return out

    def _quiet_dead(self):
        r = self.rng
        every, size = self._p(every=self._log(900, 2 * HOUR), addresses=r.randrange(1, 5))
        pool = [_rare_ip(r) for _ in range(size)]
        return [self._failed(t, r.choice(pool), 443) for t in self._calls(every, .3)]

    def _quiet_upload(self):
        r = self.rng
        total, parts = self._p(total=self._log(5e6, 5e7), parts=r.randrange(20, 80))
        dst, port = _rare_ip(r), self._port()
        return [self._to(t, dst, port, up=(up := total / parts * r.uniform(.6, 1.4)), down=up * r.uniform(.01, .3), age=20)
                for t in self._calls(44 * HOUR / parts, .2)]

    def _service_calls(self):
        r = self.rng
        every, jitter, size = self._p(every=self._log(60, 2 * HOUR), jitter=r.uniform(0, .8), addresses=r.randrange(1, 4))
        pool = self._service()[:size]
        return [self._to(t, r.choice(pool)) for t in self._calls(every, jitter)]

    def _service_upload(self):
        r = self.rng
        total, parts, back = self._p(total=self._log(2e7, 2e9), parts=round(self._log(3, 150)), back=self._log(.004, .4))
        pool, span = self._service(), self._log(2, 40) * HOUR
        return [self._to(self.start + r.random() * span, r.choice(pool), up=(up := total / parts * r.uniform(.5, 1.5)), down=up * back, age=up / 3e6)
                for _ in range(parts)]

    # Held-out attacks -------------------------------------------------------------------------------

    def _service_bursts(self):
        """Commands left at a web service: a look every few minutes, and now and then a burst of work."""
        r = self.rng
        every, busy = self._p(every=self._log(240, HOUR), busy=r.uniform(.02, .15))
        dst, out = r.choice(self._service("social", "web")), []
        for t in self._calls(every, .5):
            out.append(self._to(t, dst))
            if r.random() < busy:
                out += [self._to(t + 3 * i, dst, up=self._log(2e3, 5e5), down=self._log(1e3, 5e4)) for i in range(1, r.randrange(3, 15))]
        return out

    def _peer_table_tcp(self):
        r = self.rng
        every, known = self._p(every=self._log(180, 1800), table=r.randrange(6, 25))
        table = [(_rare_ip(r), r.randrange(1024, 65536)) for _ in range(known)]
        return [self._to(t, *peer, app="", up=self._log(100, 900), down=self._log(100, 900)) if r.random() < .5 else self._failed(t, *peer)
                for t in self._calls(every, .7) for peer in (r.choice(table),)]

    def _password_spray(self):
        r = self.rng
        every, victims, port = self._p(every=self._log(120, 1200), victims=r.randrange(3, 9), port=r.choice((22, 445, 3389)))
        targets = self._others(victims)
        return [self._to(t, r.choice(targets), port, app="", up=r.uniform(1200, 2200), down=r.uniform(1800, 3200), age=3)
                for t in self._calls(every, .5)]

    def _short_dns(self):
        r = self.rng
        every, length = self._p(every=self._log(60, 1200), length=r.randrange(8, 14))
        zone = f"{_label(r, r.randrange(5, 12))}.test"
        return [_dns(t, self.src, r.randrange(32768, 61000), "query", f"{_label(r, length)}.{_label(r, 4)}.{zone}") for t in self._calls(every, .8)]

    def _service_relay(self):
        """A stolen file at a time goes to a service in use, at night."""
        r = self.rng
        size, hour = self._p(size=self._log(5e5, 2e7), hour=r.uniform(0, 4))
        dst = r.choice(self._service("cloud", "social"))
        return [self._to(t, dst, up=size * r.uniform(.5, 1.5), down=self._log(1e3, 2e4), age=10)
                for t in self._calls(400, .8) if hour <= t % DAY / HOUR < hour + 2]

    # Ordinary changes ------------------------------------------------------------------------------

    def _home_hub(self):
        """A new home automation program asks the devices of the house for their state."""
        r = self.rng
        every, count = self._p(every=self._log(30, 600), devices=r.randrange(3, 10))
        table = [(d, r.choice((80, 8080, 1883, 443, 554))) for d in self._others(count)]
        off = r.choice(table)
        return [self._failed(t + i, *d) if d == off and r.random() < .5 else self._to(t + i, *d, app="", up=500, down=900)
                for t in self._calls(every, .02) for i, d in enumerate(table)]

    def _scheduled_copy(self):
        """A script copies files to another local device at fixed times."""
        r = self.rng
        every, port = self._p(every=r.choice((300, 600, 900, 1800, 3600)) + r.random(), port=r.choice((22, 445)))
        dst = r.choice(self._others())
        return [self._to(t, dst, port, up=self._log(4e3, 5e6), down=self._log(3e3, 2e5), age=self._log(1, 60)) for t in self._calls(every, .01)]

    def _device_switched_off(self):
        """A program keeps looking for a local device that is off, or an outside server that was shut down."""
        r = self.rng
        every, inside = self._p(every=self._log(60, HOUR), inside=r.random() < .7)
        dst, port = r.choice(self._others()) if inside else _rare_ip(r), r.choice((445, 9100, 80, 443, 22))
        return [self._failed(t, dst, port) for t in self._calls(every, .1)]

    def _file_sync(self):
        """Someone starts to keep files at a service that others here use too."""
        r = self.rng
        first, daily = self._p(first=self._log(1e7, 1e10), daily=r.randrange(5, 80))
        pool = self._service("cloud", "upload")
        out = [self._to(self.start + i * 30, r.choice(pool), up=first / 60, down=first / 60 * r.uniform(.001, .05), age=25) for i in range(60)]
        return out + [self._to(t, r.choice(pool), up=self._log(2e3, 2e7), down=self._log(1e3, 1e6), age=self._log(1, 30))
                      for t in self._calls(DAY / daily, 2) if self._awake(t)]

    def _game_night(self):
        r = self.rng
        evenings, peers = self._p(hours=r.uniform(1, 5), peers=r.randrange(5, 60))
        table, out = [(_rare_ip(r), r.randrange(1024, 65536)) for _ in range(peers)], []
        for day in (0, 1):
            begin = self.start - self.start % DAY + (day + .75) * DAY
            for t in self._calls(40, 2, start=max(begin, self.start), end=min(self.end, begin + evenings * HOUR)):
                dst = r.choice(table)
                out.append(self._failed(t, *dst, "UDP") if r.random() < .2 else self._to(t, *dst, "UDP", "", up=self._log(1e3, 1e6), down=self._log(1e3, 3e6), age=60))
        return out

    def _service_app(self):
        r = self.rng
        every, always = self._p(every=self._log(120, HOUR), always=r.random() < .5)
        pool = r.choice(self.sim.services[r.choice(("cloud", "social", "web"))])[1]
        return [self._to(t, r.choice(pool), up=self._log(500, 5e3), down=self._log(500, 5e4)) for t in self._calls(every, r.choice((.05, .3)))
                if always or self._awake(t)]

    # Held-out ordinary changes -----------------------------------------------------------------------

    def _own_mail_server(self):
        r = self.rng
        a_day = self._p(a_day=self._log(5, 200))
        friends = [_rare_ip(r) for _ in range(r.randrange(3, 40))]
        return [self._to(t, r.choice(friends), 25, app="smtp", up=self._log(2e3, 5e6), down=500, age=4) for t in self._calls(DAY / a_day, 2)]

    def _device_backup(self):
        """A computer starts to save itself to the local storage every hour."""
        r = self.rng
        size = self._p(size=self._log(1e7, 1e9))
        dst = next((h["ip"] for h in self.sim.hosts if h["role"] == "nas" and h is not self.host), self._others(1)[0])
        return [self._to(t + i * 2, dst, 445, up=size / 4 * r.uniform(.2, 1), down=5e4, age=60) for t in self._calls(HOUR, .02)
                if self._awake(t) for i in range(r.randrange(1, 5))]

    def _phone_calls(self):
        r = self.rng
        calls, _ = self._p(calls=r.randrange(2, 30), first=r.random())
        return [self._to(t + i, _rare_ip(r), r.randrange(10000, 60000), "UDP", "", up=a * 8000, down=a * 8000, age=a)
                for t in (r.uniform(self.start, self.end) for _ in range(calls)) if self._awake(t)
                for a in (self._log(20, 3600),) for i in range(r.randrange(1, 4))]

    def _service_camera_clips(self):
        """The camera now also stores its clips at a service that others use."""
        r = self.rng
        a_day = self._p(a_day=self._log(5, 150))
        pool = self._service("cloud", "upload")
        return [self._to(t, r.choice(pool), up=self._log(5e5, 2e7), down=self._log(1e3, 1e4), age=15) for t in self._calls(DAY / a_day, 2)]

    # Since 2.2 -----------------------------------------------------------------------------------------

    def _irregular_calls(self):
        """Looks for orders at a service in use, at wholly irregular times."""
        r = self.rng
        every, addresses = self._p(every=self._log(120, 3 * HOUR), addresses=r.randrange(1, 4))
        pool = self._service()[:addresses]
        return [self._to(t, r.choice(pool)) for t in self._calls(every, 2)]

    def _irregular_work(self):
        """The same, but some of the connections carry work of any size."""
        r = self.rng
        every, busy = self._p(every=self._log(120, HOUR), busy=r.uniform(.05, .3))
        dst = r.choice(self._service())
        return [self._to(t, dst, up=self._log(500, 1e6), down=self._log(500, 1e6)) if r.random() < busy else self._to(t, dst)
                for t in self._calls(every, 2)]

    def _nonstop_program(self):
        """A new harmless program that asks its service day and night, in the same way each time."""
        r = self.rng
        every, jitter = self._p(every=self._log(300, 2 * HOUR), jitter=r.choice((.3, 1, 2)))
        pool = self._service()
        return [self._to(t, r.choice(pool)) for t in self._calls(every, jitter)]

    def _waking_program(self):
        """The same, but only while its owner is awake."""
        every = self._p(every=self._log(120, HOUR))
        dst = self.rng.choice(self._service())
        return [self._to(t, dst) for t in self._calls(every, 2) if self._awake(t)]
