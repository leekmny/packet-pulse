"""Deterministic offline captures. The fixtures use private/documentation addresses only."""

from random import Random
from struct import pack

from .pcap_codec import write_pcap

CLIENT = b"\x0a\x2a\x00\x07"
SERVER = b"\xc0\x00\x02\x09"
ROUTER = b"\x0a\x2a\x00\x01"
LEFT = b"\x02\x00\x00\x00\x00\x01"
RIGHT = b"\x02\x00\x00\x00\x00\x02"


def _checksum(data):
    padded = data + (b"\0" if len(data) % 2 else b"")
    s = sum(padded[::2]) * 256 + sum(padded[1::2])
    while s >> 16:
        s = (s & 65535) + (s >> 16)
    return ~s & 65535


def _ipv4(src, dst, proto, segment, reverse=False):
    length = len(segment)
    pseudo = src + dst + pack("!BBH", 0, proto, length)
    check = _checksum(pseudo + segment) or 65535
    loc = 16 if proto == 6 else 6
    body = segment[:loc] + pack("!H", check) + segment[loc + 2 :]
    ip = pack("!BBHHHBBH", 0x45, 0, length + 20, 1, 0x4000, 64, proto, 0) + src + dst
    ethernet = (LEFT + RIGHT if reverse else RIGHT + LEFT) + b"\x08\x00"
    return ethernet + ip[:10] + pack("!H", _checksum(ip)) + ip[12:] + body


def _tcp(src, dst, sport, dport, body, seq=100, flags=0x18, reverse=False):
    if reverse:
        src, dst, sport, dport = dst, src, dport, sport
    head = pack(
        "!HHIIBBHHH", sport, dport, seq, 0 if flags == 2 else 1, 0x50, flags, 8192, 0, 0
    )
    return _ipv4(src, dst, 6, head + body, reverse)


def sample_tcp(payload: bytes, seq=100, dport=80, sport=50400, reverse=False):
    """Build an inert single test frame for checking split headers and stream order."""
    return _tcp(CLIENT, SERVER, sport, dport, payload, seq, reverse=reverse)


def _arp(i):
    sender = bytes([2, 0, 0, 0, 0, 32 + i % 2])
    arp = pack("!HHBBH", 1, 0x0800, 6, 4, 2) + sender + ROUTER + LEFT + CLIENT
    return LEFT + sender + b"\x08\x06" + arp


def _dns(src, number, name, qtype):
    labels = b"".join(
        bytes([len(label)]) + label.encode("ascii") for label in name.split(".")
    )
    query = (
        pack("!6H", number, 0x0100, 1, 0, 0, 0) + labels + b"\0" + pack("!HH", qtype, 1)
    )
    return _ipv4(
        src, ROUTER, 17, pack("!4H", 48000 + number, 53, len(query) + 8, 0) + query
    )


def _vector(data):
    return pack("!H", len(data)) + data


def _hello():
    # A single TLS record with a GREASE entry in each 16-bit vector.
    host = b"archive.training.example"
    names = _vector(b"\0" + _vector(host))
    groups = _vector(pack("!HHH", 0x4A4A, 29, 23))
    ext = (
        b"\0\0"
        + _vector(names)
        + b"\x2a\x2a\0\0"
        + b"\0\x0a"
        + _vector(groups)
        + b"\0\x0b\0\x02\x01\x00"
    )
    ciphers = _vector(pack("!HHH", 0x1A1A, 4865, 4866))
    body = b"\x03\x03" + bytes(range(32)) + b"\0" + ciphers + b"\x01\0" + _vector(ext)
    return b"\x16\x03\x01" + _vector(b"\x01" + len(body).to_bytes(3, "big") + body)


def _normal_tls(n):
    hello = _hello()
    return [
        (i * 1.6, _tcp(bytes([10, 6, 0, i % 32 + 1]), SERVER, 52000 + i, 443, hello))
        for i in range(n)
    ]


def generate_captures():
    rng = Random(42)
    one = _normal_tls(48)
    for i in range(144):
        name = f"desk{i % 16}.training.example"
        one.append((i * 1.15 + 0.15, _dns(bytes([10, 6, 0, i % 32 + 1]), i, name, 1)))
    for i in range(12):
        one.append(
            (
                4 + i * 15 + rng.uniform(-0.19, 0.19),
                _tcp(CLIENT, SERVER, 55000 + i, 8443, b"sample" * 8),
            )
        )
    for i in range(16):
        alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
        name = alphabet[i:] + alphabet[:i] + ".demo.invalid"
        one.append((7 + i * 8.1, _dns(CLIENT, i + 200, name, 16)))

    two = []
    for i in range(66):
        endpoints = bytes([10, 4, 0, i % 22 + 1]), b"\x0a\x05\x00\x03", 53000 + i, 80
        two.append(
            (
                i * 1.2,
                _tcp(
                    *endpoints, b"GET /status HTTP/1.1\r\nHost: status.example\r\n\r\n"
                ),
            )
        )
        two.append(
            (
                i * 1.2 + 0.1,
                _tcp(
                    *endpoints,
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
                    reverse=True,
                ),
            )
        )
    for i in range(24):
        two.append(
            (2 + i * 1.3, _tcp(CLIENT, SERVER, 54000 + i, 60000 + i, b"", flags=2))
        )
    two.extend((40 + i, _arp(i)) for i in range(4))

    three = _normal_tls(92)
    demo = b"GET /demo HTTP/1.1\r\nHost: notes.example\r\nAuthorization: Basic <conceptual_placeholder>\r\n\r\n"
    for i in range(2):
        three.append((i * 12 + 0.2, sample_tcp(demo, sport=49000 + i)))
    for i in range(96):
        body = bytes([i % 16]) * 1024
        three.append(
            (
                24 + i / 10,
                _tcp(b"\xc0\xa8\x0a\x08", SERVER, 50000, 8443, body, 100 + 1024 * i),
            )
        )

    def build(packets):
        return write_pcap((1_780_000_000 + t, data) for t, data in sorted(packets))

    return {
        "capture_01_beacon_dns.pcap": build(one),
        "capture_02_scan_arp.pcap": build(two),
        "capture_03_cleartext_exfil.pcap": build(three),
    }
