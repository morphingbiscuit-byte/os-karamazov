#!/usr/bin/env python3
"""karamazov-dpid on real network adapters: python3 capture_live.py <karamazov-dpid>. Needs root, and Linux with iproute2
or FreeBSD.

Two networks behind a router, each in a network namespace (FreeBSD: a jail) of its own. Checks that both adapters are read and
named, that one that is missing, goes away or comes back does not end the others, and that the program ends for a
new start when that brings one back (Linux only: nothing would start it again on FreeBSD). On Linux the router is a
network namespace too, so that the firewall of this machine has no part in it.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time

A, B, GONE = "kzta0", "kztb0", "kztc0"
RESTART_AFTER = 60.0
FREEBSD = sys.platform.startswith("freebsd")
FORWARD = "net.inet.ip.forwarding" if FREEBSD else "net.ipv4.ip_forward"


def ip(*args: str) -> None:
    subprocess.run(["ip", *args], check=True)


def run(*args: str) -> str:
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, text=True).stdout.strip()


def inside(name: str) -> list[str]:
    return ["jexec", f"ns-{name}"] if FREEBSD else ["ip", "netns", "exec", f"ns-{name}"]


def network(name: str, net: int) -> None:
    here, there = f"198.51.100.{net + 1}", f"198.51.100.{net + 2}/28"
    if FREEBSD:
        pair = run("ifconfig", "epair", "create")[:-1]
        run("jail", "-c", f"name=ns-{name}", "vnet", "persist")
        run("ifconfig", f"{pair}b", "vnet", f"ns-{name}")
        run("ifconfig", f"{pair}a", "name", name)
        run("ifconfig", name, "inet", f"{here}/28", "up")
        run(*inside(name), "ifconfig", f"{pair}b", "inet", there, "up")
        run(*inside(name), "route", "add", "default", here)
        return
    ip("netns", "add", f"ns-{name}")
    ip("link", "add", name, "type", "veth", "peer", "name", "eth0", "netns", f"ns-{name}")
    ip("addr", "add", f"{here}/28", "dev", name)
    ip("link", "set", name, "up")
    ip("-n", f"ns-{name}", "addr", "add", there, "dev", "eth0")
    ip("-n", f"ns-{name}", "link", "set", "eth0", "up")
    ip("-n", f"ns-{name}", "route", "add", "default", "via", here)


def switch(name: str, state: str) -> None:
    run("ifconfig", name, state) if FREEBSD else ip("link", "set", name, state)


def remove(*names: str) -> None:
    for name in names:
        for args in ((("ifconfig", name, "destroy"), ("jail", "-r", f"ns-{name}")) if FREEBSD else
                     (("ip", "link", "del", name), ("ip", "netns", "del", f"ns-{name}"))):
            subprocess.run(args, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def talk(source: str, address: str) -> None:
    code = ("import socket,sys\ns=socket.create_connection((sys.argv[1],8080),5)\n"
            "s.sendall(b'GET / HTTP/1.1\\r\\nHost: watched.example\\r\\n\\r\\n')\ns.recv(100)")
    subprocess.run([*inside(source), sys.executable, "-I", "-c", code, address], check=True, timeout=20)


def serve(where: str) -> subprocess.Popen:
    code = ("import socket\ns=socket.create_server(('',8080))\nprint('up',flush=True)\n"
            "while True:\n c,_=s.accept(); c.recv(500); c.sendall(b'HTTP/1.1 204 No Content\\r\\n\\r\\n'); c.close()")
    p = subprocess.Popen([*inside(where), sys.executable, "-I", "-c", code], stdout=subprocess.PIPE)
    assert p.stdout is not None
    p.stdout.readline()
    return p


class Daemon:
    def __init__(self, program: str, run: Path, names: list[str]) -> None:
        self.run = run
        policy = run / "policy"
        policy.write_text("alert | * | * | * | watched.example | * | *\n", encoding="ascii")
        (run / "dpi-stats.json").unlink(missing_ok=True)
        self.receiver = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        (run / "dpi.sock").unlink(missing_ok=True)
        self.receiver.bind(str(run / "dpi.sock"))
        shutil.chown(run / "dpi.sock", "nobody")  # the daemon gives up root
        self.receiver.listen(4)
        self.conn: socket.socket | None = None
        argv = [program, "-p", str(policy), "-r", str(run), "-e", str(run / "enforcer.sock"), "-t", str(run / "dpi.sock"), "-u", "nobody"]
        for name in names:
            argv += ["-i", name]
        self.log = open(run / "log", "w+", encoding="utf-8")  # noqa: SIM115
        self.started = time.monotonic()
        self.process = subprocess.Popen(argv, stderr=self.log)

    def said(self) -> str:
        self.log.flush()
        return (self.run / "log").read_text(encoding="utf-8")

    def interfaces(self, wait: float = 12.0) -> dict[str, dict]:
        """What the statistics say, from a file written after this call."""
        path, since, end = self.run / "dpi-stats.json", time.time(), time.monotonic() + wait
        while time.monotonic() < end:
            if path.exists() and path.stat().st_mtime > since:
                return {i["name"]: i for i in json.loads(path.read_text(encoding="ascii"))["interfaces"]}
            time.sleep(0.1)
        raise AssertionError(f"no statistics: {self.said()}")

    def events(self) -> list[dict]:
        if self.conn is None:
            self.receiver.settimeout(5)
            self.conn, _ = self.receiver.accept()
        self.conn.settimeout(1.5)
        data = b""
        try:
            while chunk := self.conn.recv(65536):
                data += chunk
        except TimeoutError:
            pass
        return [json.loads(line) for line in data.decode().splitlines()]

    def stop(self) -> float:
        begin = time.monotonic()
        self.process.terminate()
        self.process.wait(10)
        self.receiver.close()
        if self.conn is not None:
            self.conn.close()
        self.log.close()
        return time.monotonic() - begin


def check(what: str, ok: bool, detail: object = "") -> None:
    print(("ok   " if ok else "FAIL ") + what + ("" if ok else f": {detail}"), flush=True)
    if not ok:
        raise SystemExit(1)


def main() -> None:
    program = str(Path(sys.argv[1]).resolve())
    work = Path(tempfile.mkdtemp())
    server = None
    daemon = None
    before = run("sysctl", "-n", FORWARD)
    remove(A, B, GONE)
    try:
        shutil.chown(work, "nobody")
        run("sysctl", f"{FORWARD}=1")
        network(A, 0)
        network(B, 16)
        server = serve(B)

        daemon = Daemon(program, work, [A, B, GONE, A])
        got = daemon.interfaces()
        check("a missing adapter does not stop the others",
              {n: i["state"] for n, i in got.items()} == {A: "watching", B: "watching", GONE: "missing"}, got)
        talk(A, "198.51.100.18")
        events = daemon.events()
        check("both adapters see the connection, and it is reported by the name of each",
              {e["in_iface"] for e in events} == {A, B}, events)

        switch(B, "down")
        time.sleep(1)
        switch(B, "up")
        talk(A, "198.51.100.18")
        got = daemon.interfaces()
        check("one that goes down and up is still read", got[B]["state"] == "watching", got)
        check("the new connection is seen on both", {e["in_iface"] for e in daemon.events()} == {A, B})

        server.kill()
        remove(B)
        got = daemon.interfaces()
        got = daemon.interfaces()
        check("one that is removed is reported as missing, the other is still read",
              got[A]["state"] == "watching" and got[B]["state"] == "missing", got)
        network(B, 16)
        server = serve(B)
        talk(A, "198.51.100.18")
        check("the other one still reports", {e["in_iface"] for e in daemon.events()} == {A})
        early = time.monotonic() - daemon.started
        if early < RESTART_AFTER - 10:
            check("it does not start again within the first minute", daemon.process.poll() is None, daemon.said())
        if FREEBSD:
            time.sleep(max(0.0, RESTART_AFTER + 10 - (time.monotonic() - daemon.started)))
            check("it goes on with the other one", daemon.process.poll() is None and daemon.interfaces()[A]["state"] == "watching",
                  daemon.said())
        else:
            check("it ends for a new start once the adapter is back", daemon.process.wait(RESTART_AFTER + 20) == 0, daemon.said())
            check("not earlier than after a minute", time.monotonic() - daemon.started >= RESTART_AFTER, daemon.said())
        daemon.stop()

        daemon = Daemon(program, work, [A, B])
        check("the new start reads both", all(i["state"] == "watching" for i in daemon.interfaces().values()))
        took = daemon.stop()
        check("it stops at once", daemon.process.returncode == 0 and took < 2, (daemon.process.returncode, took))

        daemon = Daemon(program, work, [GONE])
        check("with no adapter at all it ends", daemon.process.wait(10) == 1, daemon.said())
        daemon.stop()
        daemon = None
    finally:
        if daemon is not None:
            daemon.process.kill()
        if server is not None:
            server.kill()
        remove(A, B, GONE)
        run("sysctl", f"{FORWARD}={before}")
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    if not FREEBSD and "--inside" not in sys.argv:
        os.execvp("unshare", ["unshare", "--net", sys.executable, "-B", str(Path(__file__).resolve()), sys.argv[1], "--inside"])
    main()
