#!/usr/bin/env python3
"""Synthetic traffic of a company network with six zones, on top of flow_sim.py.

About 200 devices by default: offices, servers, telephones, cameras and building technology, guests and
an administration network. It includes what usually causes false alarms in such places: cloud services
that change addresses all the time, nightly backups, webinars, VPN clients, administrators who log in to
many servers, monitoring, software shared between PCs, new guests every day, and scans from the internet.

Deterministic for a given seed and call sequence. The clock is local time. Every address is a
documentation address: devices are 2001:db8:a0:<zone>::<number>, because the IPv4 ranges are too small.
"""
import math
import random

from flow_sim import FlowSim, _APPS, _MIX, _SHARE, _flow, _label, _poisson, _rare_ip

ZONES = {"OFFICE": 10, "SERVERS": 20, "VOICE": 30, "IOT": 40, "GUEST": 50, "ADMIN": 60}
PREFIX = "2001:db8:a0:"
# Share of the devices, role, zone. Servers and administrators are a fixed number.
PEOPLE = (("staff", "OFFICE", .38), ("mobile", "OFFICE", .16), ("deskphone", "VOICE", .14), ("camera", "IOT", .08),
          ("sensor", "IOT", .08), ("tv", "IOT", .03), ("printer", "OFFICE", .04), ("guest", "GUEST", .09))
FIXED = (("dc", "SERVERS"), ("dc", "SERVERS"), ("fileserver", "SERVERS"), ("mailserver", "SERVERS"),
         ("webserver", "SERVERS"), ("appserver", "SERVERS"), ("appserver", "SERVERS"), ("backupserver", "SERVERS"),
         ("recorder", "SERVERS"), ("pbx", "SERVERS"), ("monitor", "ADMIN"), ("admin", "ADMIN"), ("admin", "ADMIN"))
SERVER_ROLES = frozenset(r for r, z in FIXED if z == "SERVERS")

MIX = {
    "staff": dict(web=40, saas=30, mail=10, call=3, fileshare=8, login=6, printjob=1, rare=5, stream=2, webinar=.05,
                  handover=.3, update=.5, peerupdate=.6, vpn=.05, ssh=.3),
    "mobile": dict(web=30, social=20, saas=10, mail=8, stream=5, call=2, rare=3, photos=.4, update=.3),
    "guest": dict(web=40, social=20, stream=10, rare=8, vpn=1.2, call=2, photos=.5, torrent=.15),
    "deskphone": dict(provision=1), "sensor": dict(web=.5, update=.1), "tv": dict(stream=20, web=5, update=.3),
    "camera": dict(update=.1), "printer": dict(web=1, update=.2, scan2mail=2),
    "admin": dict(web=30, saas=20, mail=8, sshserver=12, rdpserver=6, rare=5, rollout=.12, call=3, handover=.3),
    "dc": dict(web=3, update=1), "fileserver": dict(web=2, update=1, saas=1), "mailserver": dict(mailout=30, inbound=12, update=.5),
    "webserver": dict(inbound=40, web=3, update=1), "appserver": dict(saas=20, web=5, update=1, database=10),
    "backupserver": dict(web=1, update=.5), "recorder": dict(web=.5, update=.2), "pbx": dict(web=1, update=.3), "monitor": dict(web=3),
}
SHARE = {"staff": 6, "mobile": 2.5, "guest": 3, "deskphone": .05, "sensor": .05, "tv": .6, "camera": .05, "printer": .2,
         "admin": 6, "dc": 1, "fileserver": 1, "mailserver": 6, "webserver": 9, "appserver": 6, "backupserver": .3,
         "recorder": .1, "pbx": .3, "monitor": .5}
APPS = {
    "saas": (40, "TCP", 443, "tls", 8.6, 1.7, 9.6, 1.8, 3.2),
    "photos": (3, "TCP", 443, "tls", 15.2, 1.4, 9.0, .8, 3.5),
    "webinar": (3, "UDP", 443, "quic", 18.3, .7, 13.0, 1.0, 7.8),  # presenting: nearly everything goes out
    "vpn": (6, "UDP", 51820, "", 15.0, 2.0, 16.5, 2.0, 8.0),
    "nightly": (1, "TCP", 443, "tls", 19.0, .8, 11.0, .8, 6.0),
    "mailout": (30, "TCP", 25, "smtp", 9.5, 1.8, 6.5, .6, 1.5),
}
ATTACKS = ("port_scan", "host_sweep", "slow_scan", "beacon", "beacon_odd_port", "exfil_bulk", "exfil_slow", "dns_tunnel",
           "brute_force", "lateral", "iot_botnet", "crypto_miner", "ddos_out", "guest_probe", "server_backdoor",
           "ransomware_spread")
_NEW_ATTACKS = ATTACKS[-3:]
DAY = 86400.0


class OfficeSim(FlowSim):
    """Same interface as FlowSim: benign(), mix() and drift()."""

    def __init__(self, seed=1, hosts=200, start_ts=1_750_000_000.0):
        self.by_role, self.guest_day, self.guest_serial = {}, None, 0
        super().__init__(seed, 0, start_ts)
        for app, spec in APPS.items():
            self.services[app] = [self._service(app, i) for i in range(spec[0])]
        # Large services answer from pools of addresses in their own networks, not from a few fixed ones.
        self.pools = {}
        for app in ("web", "social", "saas", "stream", "update", "photos", "nightly", "call", "webinar"):
            for i, (name, _) in enumerate(self.services[app]):
                size = 1 if app == "saas" and i % 3 == 0 else self.rng.choice((4, 16, 64, 250))
                self.pools[name] = (f"2001:db8:{self.rng.randrange(0x1000, 0xffff):x}:{i:x}::", size)
        for role, zone in FIXED:
            self._join(role, zone)
        for role, zone, share in PEOPLE:
            for _ in range(max(1, round((hosts - len(FIXED)) * share))):
                self._join(role, zone)

    # Devices and addresses ----------------------------------------------------------------------

    def _lan(self, n, near=None):
        zone = near[len(PREFIX):].split(":")[0] if near else ZONES["OFFICE"]
        return f"{PREFIX}{zone}::{n}"

    def _inside(self, ip):
        return ip.startswith(PREFIX)

    def _join(self, role, zone):
        r = self.rng
        number = 10 + sum(h["zone"] == zone for h in self.hosts)
        mix = MIX[role]
        h = {"ip": f"{PREFIX}{ZONES[zone]}::{number}", "role": role, "zone": zone, "busy": 1.0, "until": 0.0,
             "share": SHARE[role] * r.lognormvariate(0, .5), "timers": {}, "cloud": r.randrange(5),
             "apps": list(mix), "weights": list(mix.values()),
             "suite": r.sample(range(APPS["saas"][0]), 12), "shift": r.choice((-1, 0, 0, 0, 1))}
        timers = {"ntp": (r.choice((1024, 2048, 3600)), 5)}
        if role in ("staff", "admin"):
            timers.update(agent=(300, 15), directory=(5400, 600), chat=(r.uniform(50, 70), 6))
        elif role in ("mobile", "guest"):
            timers["push"] = (r.uniform(900, 1700), 90)
        elif role == "deskphone":
            timers["register"] = (r.choice((60, 120, 300)), 1)
        elif role == "sensor":
            timers["checkin"] = (r.choice((60, 300, 600)), .5)
        elif role == "monitor":
            timers["poll"] = (300, 1)
        elif role == "recorder":
            timers["record"] = (900, 2)
        for kind, (period, jitter) in timers.items():
            h["timers"][kind] = [self.t + r.uniform(0, period), period, jitter]
        self.hosts.append(h)
        self.by_role.setdefault(role, []).append(h)
        return h

    def drift(self, kind):
        if kind == "new_device":
            self.drifts.add(kind)
            for role, zone in (("camera", "IOT"), ("staff", "OFFICE"), ("appserver", "SERVERS"), ("deskphone", "VOICE")):
                self._join(role, zone)
        elif kind == "isp_change":
            super().drift(kind)
            self.pools = {name: (f"2001:db8:{self.rng.randrange(0x1000, 0xffff):x}:{i:x}::", size)
                          for i, (name, (_, size)) in enumerate(self.pools.items())}
        elif kind == "new_app":
            self.drifts.add(kind)
            for h in self.hosts:
                if h["role"] in ("staff", "mobile") and self.rng.random() < .8:
                    h["apps"].append("newapp")
                    h["weights"].append(sum(h["weights"]) * self.rng.uniform(.08, .2))
        else:
            super().drift(kind)

    def _at(self, name, ips):
        """An address of this service now: mostly one of a few popular ones, sometimes any of its pool."""
        r = self.rng
        if name not in self.pools:
            return r.choice(ips)
        prefix, size = self.pools[name]
        return f"{prefix}{1 + int(size * r.random() ** 2.5):x}"

    # Ordinary traffic ---------------------------------------------------------------------------

    def _service_flow(self, ts, h, app, svc=None):
        r = self.rng
        _, proto, port, aproto, um, us, dm, ds, am = APPS.get(app) or _APPS[app]
        name, ips = svc or r.choice(self.services[app])
        up, down = min(r.lognormvariate(um, us), 5e9), min(r.lognormvariate(dm, ds), 5e9)
        if app == "call":
            down = up * r.uniform(.5, 3)
        self._conn(ts, h, self._at(name, ips), port or r.randrange(27000, 27050), proto, aproto,
                   up, down, min(r.lognormvariate(am, .9), 6 * 3600))
        return name

    def _to(self, ts, h, role, port, app, up, down, age, proto="TCP"):
        r = self.rng
        peers = [p for p in self.by_role.get(role, ()) if p is not h]
        if peers:
            self._conn(ts, h, r.choice(peers)["ip"], port, proto, app, r.lognormvariate(up, 1.5),
                       r.lognormvariate(down, 1.8), r.lognormvariate(age, 1.2))

    def _action(self, ts, h, app):
        r = self.rng
        if app == "saas":
            svc = self.services[app][r.choice(h.get("suite", range(12)))]
            if r.random() < .3:
                self._lookup(ts, h, svc[0], r.choice(("A", "AAAA", "HTTPS")))
            for _ in range(r.randrange(1, 5)):
                self._service_flow(ts + r.uniform(.05, 3), h, app, svc)
        elif app in ("photos", "webinar", "vpn"):
            svc = self.services[app][h["cloud"] % len(self.services[app])]
            self._lookup(ts, h, svc[0])
            for _ in range(r.randrange(1, 6) if app == "photos" else 1):
                self._service_flow(ts + r.uniform(.1, 40), h, app, svc)
        elif app == "handover":  # sends a large file through a service nobody else here uses
            self._lookup(ts, h, f"{_label(r, 9)}.example.net")
            self._conn(ts + .1, h, _rare_ip(r), 443, "TCP", "tls", r.lognormvariate(15.5, 1.2), r.lognormvariate(9, .8),
                       r.lognormvariate(3.5, .8))
        elif app == "fileshare":
            for _ in range(r.choice((1, 1, 2, 4))):
                self._to(ts + r.uniform(0, 20), h, "fileserver", 445, "smb", 10, 11.5, 4)
        elif app == "login":
            for port, name in r.sample(((88, "krb5"), (389, "ldap"), (445, "smb"), (636, "tls"), (135, "dcerpc")), 3):
                self._to(ts + r.uniform(0, 2), h, "dc", port, name, 7.5, 8, 1)
        elif app == "database":
            self._to(ts, h, "appserver", 5432, "", 8.5, 9.5, 3)
        elif app == "printjob":
            self._to(ts, h, "printer", 9100, "", 12.5, 6, 2)
        elif app == "scan2mail":
            self._to(ts, h, "mailserver", 25, "smtp", 13.5, 6.5, 2)
        elif app == "provision":
            self._to(ts, h, "pbx", 443, "tls", 7, 9, 1)
        elif app in ("sshserver", "rdpserver", "ssh"):
            role = r.choice(("appserver", "webserver", "fileserver", "mailserver", "dc", "monitor") if app != "ssh" else ("appserver",))
            self._to(ts, h, role, 3389 if app == "rdpserver" else 22, "rdp" if app == "rdpserver" else "ssh", 10, 11, 5)
        elif app == "rollout":  # an administrator (or a script) works through many machines
            for i, p in enumerate(r.sample(self.by_role["staff"], min(len(self.by_role["staff"]), r.randrange(3, 25)))):
                on = r.random() < .8
                self._conn(ts + i * r.uniform(4, 40), h, p["ip"], 5985, "TCP", "http" if on else "",
                           r.lognormvariate(9, 1) if on else 120, r.lognormvariate(9.5, 1) if on else 0, 3 if on else 0)
        elif app == "peerupdate":  # Windows shares updates between PCs; some of them are switched off
            for p in r.sample(self.by_role["staff"], min(len(self.by_role["staff"]), r.randrange(1, 7))):
                on = r.random() < .7
                self._conn(ts + r.uniform(0, 30), h, p["ip"], 7680, "TCP", "", r.lognormvariate(7, 1) if on else 120,
                           r.lognormvariate(14, 2) if on else 0, 5 if on else 0)
        elif app == "mailout":
            name = r.choice(self.services[app]) if r.random() < .7 else (f"{_label(r, 8)}.example.org", [_rare_ip(r)])
            self._lookup(ts, h, name[0], "MX")
            self._conn(ts + .1, h, r.choice(name[1]), 25, "TCP", "smtp", r.lognormvariate(10, 1.9), r.lognormvariate(6.5, .5),
                       r.lognormvariate(1.5, 1))
        elif app == "inbound":
            ports = {"mailserver": (25, 25, 587, 993), "webserver": (443, 443, 443, 80)}[h["role"]]
            port = r.choice(ports)
            self._emit(_flow(ts, _rare_ip(r), r.randrange(1024, 65535), h["ip"], port, "TCP",
                             {25: "smtp", 80: "http"}.get(port, "tls"), r.lognormvariate(7.5, 1.3),
                             r.lognormvariate(9.5, 1.8), r.lognormvariate(1.5, 1.2)))
        else:
            super()._action(ts, h, app)

    def _timer(self, ts, h, kind):
        r = self.rng
        home = h["role"] in ("staff", "admin", "mobile", "guest")
        if home and not self._present(h, ts):
            return
        if kind == "agent":  # endpoint protection reports to its maker's cloud
            self._conn(ts, h, self._at(*self.services["saas"][0]), 443, "TCP", "tls", r.lognormvariate(8.5, .5), r.lognormvariate(7.5, .4), 2)
        elif kind == "chat":
            self._conn(ts, h, self._at(*self.services["saas"][1]), 443, "TCP", "tls", r.lognormvariate(6.8, .3), r.lognormvariate(6.8, .5), 1)
        elif kind == "directory":
            self._action(ts, h, "login")
        elif kind == "push":
            self._conn(ts, h, self._at(*self.services["social"][0]), 5228, "TCP", "tls", 900 + r.randrange(200), 1200, r.uniform(600, 900))
        elif kind == "register":
            self._to(ts, h, "pbx", 5060, "sip", 6.5, 6.5, 0, "UDP")
        elif kind == "record":
            for cam in self.by_role.get("camera", ()):
                size = r.lognormvariate(18, .3)
                self._conn(ts + r.random(), h, cam["ip"], 554, "TCP", "rtsp", size / 60, size, 890)
        elif kind == "poll":
            for i, p in enumerate(self.hosts):
                if p is h or p["zone"] in ("OFFICE", "GUEST") and p["role"] != "printer":
                    continue
                up = r.random() < .995
                self._emit(_flow(ts + i * .02, h["ip"], r.randrange(32768, 61000), p["ip"], 161, "UDP", "snmp",
                                 300, 900 if up else 0, 0, pu=2, pd=2 if up else 0))
        elif kind == "ntp":
            self._conn(ts, h, "203.0.113.55", 123, "UDP", "ntp", 90, 90, 0, pu=1, pd=1)
        elif kind == "checkin":
            self._conn(ts, h, f"198.51.100.{200 + h['cloud']}", 8883, "TCP", "mqtt", 420 + r.randrange(24), 310 + r.randrange(16), 1)

    def _present(self, h, ts):
        """Office hours by person, phones a bit longer, guests only the day they are here."""
        day, hour = int(ts // DAY), ts % DAY / 3600
        if h["role"] == "guest" and h.get("day") != day:
            return False
        if (day + 3) % 7 >= 5:
            return h["role"] == "admin" and random.Random(f"{h['ip']}{day}").random() < .2
        return 8 + h["shift"] <= hour < 17.5 + h["shift"]

    def _level(self, h, ts):
        """How active a device is now, 1 being its average."""
        hour, role = ts % DAY / 3600, h["role"]
        workday = (int(ts // DAY) + 3) % 7 < 5
        if role in ("staff", "admin", "mobile", "guest"):
            if not self._present(h, ts):
                return .02 if role in ("staff", "admin") else 0  # PCs left on
            return 2.6 * (.55 if 12 <= hour < 13 else 1) * (1.25 if 9 <= hour < 11 else 1)
        if role in ("webserver", "mailserver"):
            return .6 + .8 * math.exp(-((hour - 14) / 5) ** 2) if workday else .5
        if role == "tv":
            return 2.4 if workday and 8 <= hour < 18 else 0
        return 1.3 if workday and 7 <= hour < 19 else .7

    def _fill(self, start, end, per_hour):
        r, span = self.rng, end - start
        day, hour = int(start // DAY), int(start % DAY // 3600)
        if day != self.guest_day:  # other guests every day; the address pool is shared, as with DHCP
            self.guest_day = day
            for h in self.by_role.get("guest", ()):
                if r.random() < .5:
                    self.guest_serial = (self.guest_serial + 1) % 180
                    h["ip"], h["cloud"] = f"{PREFIX}{ZONES['GUEST']}::{40 + self.guest_serial}", r.randrange(6)
                    h["day"] = day
                else:
                    h["day"] = None
        total = sum(h["share"] for h in self.hosts)
        for h in self.hosts:
            if start >= h["until"]:
                h["busy"], h["until"] = min(r.lognormvariate(-.5, 1.0), 8), start + r.expovariate(1 / 1500)
            level = self._level(h, start)
            if "work_from_home" in self.drifts and h["role"] == "staff":
                level *= .4
            for _ in range(_poisson(r, per_hour * h["share"] / total * level * h["busy"] * span / 3600 / 4.5)):
                self._action(start + r.random() * span, h, r.choices(h["apps"], h["weights"])[0])
            for kind, tm in h["timers"].items():
                while tm[0] < end:
                    if tm[0] >= start:
                        self._timer(tm[0], h, kind)
                    tm[0] += max(1.0, tm[1] + r.uniform(-tm[2], tm[2]))
        if 1 <= hour < 4:  # every server is copied to the backup server, and that to the cloud
            backup = self.by_role["backupserver"][0]
            for role in SERVER_ROLES - {"backupserver"}:
                if r.random() < span / 3600:
                    self._to(start + r.random() * span, backup, role, 22 if role != "dc" else 445, "ssh", 12, 20, 6)
            for _ in range(_poisson(r, span / (120 if "backup" not in self.drifts else 40))):
                self._service_flow(start + r.random() * span, backup, "nightly")
        # The internet scans every public address all the time: mostly one port, now and then many.
        for _ in range(_poisson(r, span / 90)):
            src, target = _rare_ip(r), r.choice(self.by_role["webserver"] + self.by_role["mailserver"])["ip"]
            ports = r.sample(range(1, 10000), r.randrange(15, 60)) if r.random() < .004 else [r.choice((22, 23, 80, 443, 3389, 8080, 5060))]
            for i, port in enumerate(ports):
                self._emit(_flow(start + r.random() * span + i * .2, src, r.randrange(1024, 65535), target, port, "TCP", "", 60, 54, 0, pu=1, pd=1))

    # Attacks ------------------------------------------------------------------------------------

    def _attack(self, name, start, end, rng, source=None):
        if name not in _NEW_ATTACKS:
            if source is None:  # a machine that is on during the attack
                roles = {"iot_botnet": ("camera", "sensor", "tv"), "lateral": ("camera", "printer", "staff")}.get(name, ("staff", "appserver", "admin"))
                source = rng.choice([h for h in self.hosts if h["role"] in roles])["ip"]
            yield from super()._attack(name, start, end, rng, source)
            return
        r, t = rng, start + rng.uniform(0, 600)

        def f(src, d, port, app="", up=120, down=0, age=0, **kw):
            return _flow(t, src, r.randrange(32768, 61000), d, port, "TCP", app, up, down, age, **kw)

        servers = [h["ip"] for h in self.hosts if h["zone"] == "SERVERS"]
        if name == "guest_probe":  # a visitor looks for open administration ports from the guest network
            src = f"{PREFIX}{ZONES['GUEST']}::{240 + r.randrange(10)}"
            while t < end:
                for d in r.sample(servers, min(6, len(servers))):
                    yield f(src, d, r.choice((22, 80, 443, 445, 3389, 8080, 8443)))
                    t += r.expovariate(1 / 6)
                t += r.uniform(60, 900)
        elif name == "server_backdoor":  # a server that never called out before fetches orders at odd moments
            src, dst, port = r.choice(self.by_role["webserver"] + self.by_role["fileserver"])["ip"], _rare_ip(r), r.choice((443, 8443, 53211))
            wait = r.uniform(120, 500)
            while t < end:
                yield f(src, dst, port, "tls", r.randrange(400, 3000), r.randrange(300, 6000), r.randrange(1, 20))
                t += wait * r.uniform(.8, 1.2)
        else:  # one PC opens file shares and remote control on all others, one after another
            src = r.choice(self.by_role["staff"])["ip"]
            for p in r.sample(self.hosts, len(self.hosts)):
                if t >= end:
                    return
                if p["ip"] != src and p["zone"] in ("OFFICE", "SERVERS"):
                    ok = r.random() < .5
                    yield f(src, p["ip"], r.choice((445, 445, 445, 3389)), "smb" if ok else "", 40000 if ok else 120, 9000 if ok else 0, 4 if ok else 0)
                    t += r.expovariate(1 / 25)

    def mix(self, hours, attacks, *, flows_per_hour=6000):
        import heapq
        unknown = set(attacks) - set(ATTACKS)
        if unknown:
            raise ValueError(f"unknown attacks: {sorted(unknown)}")
        start, end = self.t, self.t + hours * 3600
        streams = [self.benign(hours, flows_per_hour=flows_per_hour)]
        streams += [((ev, name) for ev in self._attack(name, start, end, self._attack_rng(name))) for name in attacks]
        yield from heapq.merge(*streams, key=lambda x: x[0]["timestamp"])

    def benign(self, hours, *, flows_per_hour=6000):
        return super().benign(hours, flows_per_hour=flows_per_hour)


if __name__ == "__main__":
    import collections
    import ipaddress
    import time

    sim, began, count = OfficeSim(seed=1), time.perf_counter(), collections.Counter()
    last, hours = 0.0, collections.Counter()
    for event, _ in sim.benign(48):
        assert event["timestamp"] >= last
        last = event["timestamp"]
        count[event.get("app_proto") or event["proto"]] += 1
        hours[int(last % DAY // 3600)] += 1
        for key in ("src_ip", "dest_ip"):
            ip = ipaddress.ip_address(event.get(key, "2001:db8::1"))
            assert any(ip in ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
                       if ipaddress.ip_network(n).version == ip.version), ip
    print(len(sim.hosts), "devices,", sum(count.values()), "events in 48 h,", round(time.perf_counter() - began), "s")
    print(count.most_common(12), [hours[h] for h in range(24)])
