"""Load on the web proxy scanner: memory, threads and waiting time under many slow or huge requests at once.

Run on Linux: python3 tests/bench_icap.py [--at-once 32,64,200]. Each case starts a server of its own on loopback
with the default scanner. The load comes from one client. While the load lasts, another client asks for a small page over and over, on a new
connection each time; what it waits is what other people on the network would wait. The numbers belong to the machine
they were measured on.
"""

from __future__ import annotations

import argparse
import gzip
import os
from pathlib import Path
import random
import socket
import subprocess
import sys
import threading
import time

REPO_ROOT = Path(__file__).resolve().parent.parent
AVD = REPO_ROOT / "daemon" / "karamazov-avd"
MIB = 1 << 20
SERVER = ("import sys; sys.path[:0] = sys.argv[1:3]; import icap_server as i\n"
          "s = i.KaramazovICAPServer(port=0); print(s.server_port, flush=True); s.serve_forever()")


def request(body: bytes, coding: str = "", chunk: int = 65536, client: str = "192.0.2.9") -> tuple[bytes, list[bytes]]:
    req = b"GET http://www.example/file.bin HTTP/1.1\r\nHost: www.example\r\n\r\n"
    res = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n" + (
        f"Content-Encoding: {coding}\r\n".encode() if coding else b"") + b"\r\n"
    head = (f"RESPMOD icap://127.0.0.1/respmod ICAP/1.0\r\nHost: 127.0.0.1\r\nX-Client-IP: {client}\r\nAllow: 204\r\nEncapsulated: req-hdr=0, "
            f"res-hdr={len(req)}, res-body={len(req) + len(res)}\r\n\r\n").encode() + req + res
    parts = [b"%x\r\n" % len(body[i:i + chunk]) + body[i:i + chunk] + b"\r\n" for i in range(0, len(body), chunk)]
    return head, [*parts, b"0\r\n\r\n"]


def ask(port: int, head: bytes, parts: list[bytes], pause: float = 0.0, timeout: float = 60.0) -> str:
    """The status of the answer, or why there was none."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
            s.sendall(head)
            for part in parts:
                s.sendall(part)
                if pause:
                    time.sleep(pause)
            return s.recv(64).split(b"\r\n")[0].decode("ascii", "replace")[9:12] or "closed"
    except OSError as exc:
        return type(exc).__name__


class Server:
    def __init__(self) -> None:
        self.proc = subprocess.Popen([sys.executable, "-B", "-c", SERVER, str(AVD), str(AVD.parent / "karamazov-ml")],
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        assert self.proc.stdout is not None
        self.port = int(self.proc.stdout.readline())

    def status(self, name: str) -> int:
        for line in Path(f"/proc/{self.proc.pid}/status").read_text().splitlines():
            if line.startswith(name + ":"):
                return int(line.split()[1])
        return 0

    def stop(self) -> None:
        self.proc.kill()
        self.proc.wait()


def load(name: str, at_once: int, head: bytes, parts: list[bytes], pause: float = 0.0, seconds: float = 20.0) -> dict:
    server = Server()
    answers: dict[str, int] = {}
    lock, over = threading.Lock(), threading.Event()

    def one() -> None:
        got = ask(server.port, head, parts, pause)
        with lock:
            answers[got] = answers.get(got, 0) + 1

    small, waits, lost, threads = request(b"<html>ordinary page</html>" * 40, client="192.0.2.10"), [], 0, 0
    try:
        workers = [threading.Thread(target=one, daemon=True) for _ in range(at_once)]
        began = time.monotonic()
        for w in workers:
            w.start()
        time.sleep(0.5)
        while any(w.is_alive() for w in workers) and time.monotonic() - began < seconds:
            t = time.monotonic()
            if ask(server.port, *small, timeout=10.0) != "204":
                lost += 1
            waits.append(time.monotonic() - t)
            threads = max(threads, server.status("Threads"))
            time.sleep(0.1)
        took = time.monotonic() - began
        over.set()
        waits.sort()
        return {"case": name, "at_once": at_once, "peak_mib": round(server.status("VmHWM") / 1024), "threads": threads,
                "seconds": round(took, 1), "answers": answers, "others_asked": len(waits), "others_refused": lost,
                "others_median_s": round(waits[len(waits) // 2], 2) if waits else None,
                "others_worst_s": round(waits[-1], 2) if waits else None}
    finally:
        server.stop()


def cases() -> dict[str, tuple]:
    noise = random.Random(1).randbytes(24 * MIB)
    text = (b"The quick brown fox jumps over the lazy dog. " * 600_000)[:24 * MIB]
    return {
        "huge": (*request(noise),),
        "huge_one_chunk": (*request(noise, chunk=24 * MIB),),
        "unpacks_to_huge": (*request(gzip.compress(text, 1), "gzip"),),
        "slow": (*request(b"x" * 4000, chunk=10), 0.5),
    }


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--at-once", default="32,64")
    ap.add_argument("--only", default="")
    args = ap.parse_args()
    print(f"{os.cpu_count()} processors")
    for case, (head, parts, *pause) in cases().items():
        if args.only and case not in args.only.split(","):
            continue
        for n in args.at_once.split(","):
            print(load(case, int(n), head, parts, *pause), flush=True)
