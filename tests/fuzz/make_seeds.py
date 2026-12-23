"""Write starting inputs for fuzz_dpid: valid frames of each kind the parser knows."""
import os
import struct
import sys


def ip4(proto, payload, options=b"", frag=0):
    ihl = 5 + len(options) // 4
    return struct.pack("!BBHHHBBH4s4s", 0x40 | ihl, 0, ihl * 4 + len(payload), 1, frag, 64, proto, 0,
                       bytes([192, 0, 2, 10]), bytes([198, 51, 100, 7])) + options + payload


def ip6(proto, payload, ext=b"", first=None):
    body = ext + payload
    return struct.pack("!IHBB", 0x60000000, len(body), proto if first is None else first, 64) + \
        bytes.fromhex("20010db8000000000000000000000001") + bytes.fromhex("20010db8000000000000000000000002") + body


def tcp(payload, sport=40000, dport=443, flags=0x18):
    return struct.pack("!HHIIBBHHH", sport, dport, 1, 2, 0x50, flags, 1000, 0, 0) + payload


def udp(payload, sport=40000, dport=53):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


LINK = {"null": 1, "ppp": 2, "raw": 3, "pppoe": 4, "sll": 5, "sll2": 6}  # fuzz_dpid.c: 0 is Ethernet

# A QUIC connection to blocked.example: a ClientHello in two protected packets, as in tests/test_policy.c.
QUIC = [bytes.fromhex(text) for text in (
    "c20000000108080706050403020103010203004041e4603552b6105afa81c0c7746db13efe656a74f7cf6c9905531269e1cc"
    "c00b75c44faa704fcfaf4364e788b6a167283dbfb0accf6a6b0ccc0fa6ddebc3a39e73d8",
    "c60000000108080706050403020103010203004038ccc9f0b1dfb53f92a59402d6c95f89bd7a998d672dfa039813a2c4857f"
    "72f0961c6b2de6621ff1278393f4272e9ad1a1addfff9334abaa14")]


def eth(kind, payload, tags=()):
    out = b"\x02\0\0\0\0\1\x02\0\0\0\0\2"
    for tag in tags:
        out += struct.pack("!HH", 0x8100, tag)
    return out + struct.pack("!H", kind) + payload


def hello(name):
    sni = struct.pack("!HHHBH", 0, len(name) + 5, len(name) + 3, 0, len(name)) + name
    body = b"\x03\x03" + b"\0" * 32 + b"\0" + b"\0\x02\x13\x01" + b"\x01\0" + struct.pack("!H", len(sni)) + sni
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def frames():
    dns = b"\0\1\1\0\0\1\0\0\0\0\0\0\3www\7example\0\0\1\0\1"
    http = b"GET / HTTP/1.1\r\nHost: abc.test\r\n\r\n"
    yield "tls", [eth(0x0800, ip4(6, tcp(hello(b"a.b.c.example"))))]
    yield "http", [eth(0x0800, ip4(6, tcp(http, dport=80)), tags=(7,))]
    yield "ssh", [eth(0x0800, ip4(6, tcp(b"SSH-2.0-OpenSSH_9.6\r\n", dport=22)))]
    yield "dns", [eth(0x0800, ip4(17, udp(dns)))]
    yield "dnstcp", [eth(0x0800, ip4(6, tcp(struct.pack("!H", len(dns)) + dns, dport=53)))]
    yield "quic", [eth(0x0800, ip4(17, udp(b"\xc3\0\0\0\1" + bytes(range(256)), dport=443)))]
    yield "icmp", [eth(0x0800, ip4(1, b"\x08\0\0\0" + b"x" * 24))]
    yield "opts", [eth(0x0800, ip4(6, tcp(http), options=b"\1" * 8))]
    yield "frag4", [eth(0x0800, ip4(17, udp(dns), frag=0x2000)), eth(0x0800, ip4(17, b"y" * 32, frag=4))]
    yield "ip6", [eth(0x86DD, ip6(6, tcp(hello(b"v6.example")))), eth(0x86DD, ip6(17, udp(dns)))]
    yield "ip6ext", [eth(0x86DD, ip6(6, tcp(http), ext=bytes([60, 0]) + b"\0" * 6 + bytes([44, 0]) + b"\0" * 6 +
                                     bytes([6, 0, 0, 1, 0, 0, 0, 9]), first=0))]
    yield "ip6hip", [eth(0x86DD, ip6(6, tcp(b"", flags=2))), eth(0x86DD, ip6(6, tcp(hello(b"v6.example")[:40]))),
                     eth(0x86DD, ip6(6, tcp(b""), ext=bytes([6, 0]) + b"\0" * 6, first=139))]
    yield "esp", [eth(0x86DD, ip6(50, b"z" * 40)), eth(0x0800, ip4(51, b"z" * 40))]
    for kind, head in (("null", b"\2\0\0\0"), ("ppp", b"\xff\3\0\x21"), ("raw", b""), ("pppoe", b"\x11\0\0\7\0\x50\0\x21"),
                       ("sll", b"\0\0\0\1\0\6" + b"\0" * 8 + b"\x08\0"), ("sll2", b"\x08\0" + b"\0" * 18)):
        yield kind, [(LINK[kind], head + ip4(6, tcp(http, dport=80)))]
    yield "ethpppoe", [eth(0x8864, b"\x11\0\0\7\0\x50\0\x21" + ip4(6, tcp(http, dport=80)))]
    yield "quicname", [eth(0x0800, ip4(17, udp(part, dport=443)), tags=(7,)) for part in QUIC]
    yield "quic6", [eth(0x86DD, ip6(17, udp(part, dport=443)), tags=(7,)) for part in QUIC]
    yield "both", [eth(0x0800, ip4(17, udp(dns))), eth(0x0800, ip4(17, udp(dns))[:12] + bytes([198, 51, 100, 7, 192, 0, 2, 10]) +
                                                       udp(dns, sport=53, dport=40000))]
    yield "many", [eth(0x0800, ip4(17, udp(dns, sport=1000 + n))) for n in range(12)]


def pieces(folder):
    """Input for fuzz_names.c: messages in one to four segments, in order and turned round."""
    os.makedirs(folder, exist_ok=True)
    tls = hello(b"abc.example")
    split = b"\x16\3\1" + struct.pack("!H", 40) + tls[5:45] + b"\x16\3\1" + struct.pack("!H", len(tls) - 45) + tls[45:]
    web = b"GET http://a@b.test/ HTTP/1.1\r\n\r\n", b"POST /a HTTP/1.1\r\nAccept: */*\r\nHost: abc.test\r\n\r\n", \
        b"\r\nX-A ftp://a.test/ HTTP/1.1\r\nHost: A.test\r\n\r\n", b"CONNECT a.test:443 HTTP/1.1\r\nHost:\r\n b.test\r\n\r\n"
    for number, text in enumerate((tls, split, *web)):
        for count in range(1, 5):
            size = len(text) // count + 1
            steps = [struct.pack("<BBHH", 0x20, 0, at, size) for at in range(0, len(text), size)]
            for turned in (steps, steps[::-1]):
                with open(os.path.join(folder, f"{number}-{count}-{turned is steps}"), "wb") as fh:
                    fh.write(bytes([len(steps)]) + b"".join(turned) + text)


def main(folder):
    os.makedirs(folder, exist_ok=True)
    for name, items in frames():
        with open(os.path.join(folder, name), "wb") as fh:
            for item in items:
                link, item = item if isinstance(item, tuple) else (0, item)
                fh.write(struct.pack("!HB", link << 13 | len(item), 3) + item)


if __name__ == "__main__":
    pieces(sys.argv[2]) if sys.argv[1] == "names" else main(sys.argv[1])
