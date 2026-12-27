"""Bounded Ethernet dissection. Only sanitized packets leave analyze_capture()."""

import hashlib
import json
import re
from ipaddress import IPv4Address
from struct import unpack_from

from .pcap_codec import Frame, parse_capture
from .stream_reassembler import redact_streams
from .threat_hunters import hunt

TCP_FLAGS = ("FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR")
CLEAR_PORTS = {21, 23, 80, 8080}
EXPOSURE = re.compile(
    rb"<conceptual_placeholder>|(?:proxy-)?authorization[ \t]*:|(?:^|[\r\n])pass[ \t]+|"
    rb"(?:^|[^a-z0-9])(?:password|passwd|pwd|secret|username|(?:access[_-]?)?token|"
    rb"api[_-]?key|client[_-]?secret|session(?:id)?|(?:set-)?cookie)[\"']?[ \t]*[:=]",
    re.IGNORECASE,
)
REQUEST = re.compile(
    rb"(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|CONNECT|TRACE) ([!-~]+) (HTTP/1\.[01])"
)
RESPONSE = re.compile(rb"HTTP/1\.[01] [1-5][0-9]{2}(?: [^\r\n]*)?")
DOMAIN = re.compile(rb"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}")
HEADER_NAMES = {
    name.lower().encode("ascii"): name
    for name in (
        "Host",
        "Authorization",
        "Proxy-Authorization",
        "Content-Type",
        "Content-Length",
        "Cookie",
        "Set-Cookie",
        "User-Agent",
        "Connection",
        "Accept",
        "Referer",
        "X-Api-Key",
    )
}


def _check(test):
    if not test:
        raise ValueError("잘못되었거나 잘린 계층 헤더입니다.")


class _Cursor:
    """Read length-prefixed TLS fields without crossing a parent vector boundary."""

    def __init__(self, data):
        self.data = data
        self.pos = 0

    def __bool__(self):
        return self.pos < len(self.data)

    def take(self, n):
        start = self.pos
        self.pos += n
        _check(self.pos <= len(self.data))
        return self.data[start : self.pos]

    def number(self, n=2):
        return int.from_bytes(self.take(n), "big")

    def vector(self, n=2):
        return self.take(self.number(n))


def _grease(n):
    return n >> 8 == n & 255 and n & 15 == 10


def _codes(data):
    _check(len(data) % 2 == 0)
    numbers = (unpack_from("!H", data, pos)[0] for pos in range(0, len(data), 2))
    return [code for code in numbers if not _grease(code)]


def _client_hello(data):
    record = _Cursor(data)
    _check(record.number(1) == 22 and 0x0301 <= record.number() <= 0x0303)
    handshake = _Cursor(record.vector())
    _check(handshake.number(1) == 1)
    hello = _Cursor(handshake.vector(3))
    version = hello.number()
    hello.take(32)
    _check(len(hello.vector(1)) <= 32)
    suites = _codes(hello.vector())
    _check(hello.vector(1))
    ext = _Cursor(hello.vector() if hello else b"")
    _check(not hello)
    extensions, curves, formats = [], [], []
    sni = None
    while ext:
        kind, value = ext.number(), _Cursor(ext.vector())
        if _grease(kind):
            continue
        extensions.append(kind)
        if kind == 0:
            names = _Cursor(value.vector())
            while names:
                name_type, host = names.number(1), names.vector()
                if name_type == 0 and DOMAIN.fullmatch(host):
                    sni = host.decode("ascii")
        elif kind == 10:
            curves = _codes(value.vector())
        elif kind == 11:
            formats = list(value.vector(1))
    parts = [str(version)] + [
        "-".join(map(str, codes)) for codes in (suites, extensions, curves, formats)
    ]
    ja3 = ",".join(parts)
    # This is an interoperability identifier, never a security or integrity check.
    fingerprint = hashlib.md5(ja3.encode("ascii"), usedforsecurity=False).hexdigest()
    return {
        "tls_version": version,
        "cipher_suites": suites,
        "extensions": extensions,
        "elliptic_curves": curves,
        "ec_point_formats": formats,
        "sni": sni,
        "ja3": ja3,
        "fingerprint": fingerprint,
    }


def _dns_question(data):
    _check(len(data) >= 12)
    ident, flags, count = unpack_from("!HHH", data)
    _check(count)
    labels, visited = [], set()
    pos, total, end = 12, 0, None
    while True:
        _check(pos < len(data) and pos not in visited and len(visited) < 128)
        visited.add(pos)
        width = data[pos]
        pos += 1
        if not width:
            break
        if width & 192 == 192:
            _check(pos < len(data))
            if end is None:
                end = pos + 1
            pos = ((width & 63) << 8) | data[pos]
            continue
        total += width + 1
        _check(width <= 63 and total <= 254 and pos + width <= len(data))
        label = data[pos : pos + width]
        _check(re.fullmatch(rb"[A-Za-z0-9_*-]+", label))
        labels.append(label.decode("ascii"))
        pos += width
    stop = end or pos
    _check(stop + 4 <= len(data))
    qtype, qclass = unpack_from("!HH", data, stop)
    question = {
        "id": ident,
        "qr": flags >> 15,
        "qname": ".".join(labels) or ".",
        "qtype": qtype,
        "qclass": qclass,
    }
    return question, stop + 4


def _http(data, safe):
    """Allow only protocol tokens, a short path and a syntactically valid host."""
    stop = data.find(b"\n", 0, 8192)
    if stop < 0:
        return None
    line = data[:stop].rstrip(b"\r")
    match = REQUEST.fullmatch(line)
    if match:
        path = match[2].partition(b"?")[0]
        if not re.fullmatch(rb"/[A-Za-z0-9_./-]{0,127}", path):
            path = b""
        cut = match.start(2) + len(path)
        safe[:cut] = data[:cut]
        safe[match.start(3) - 1 : stop + 1] = data[match.start(3) - 1 : stop + 1]
        summary = f"{match[1].decode('ascii')} {path.decode('ascii') or '***'}"
        http = {"method": match[1].decode("ascii"), "path": path.decode("ascii")}
    elif RESPONSE.fullmatch(line):
        safe[:12] = line[:12]
        safe[len(line) : stop + 1] = data[len(line) : stop + 1]
        summary = line[:12].decode("ascii")
        http = {"status": int(line[9:12])}
    else:
        return None
    headers = http["headers"] = {}
    pos = stop + 1
    for _ in range(128):
        stop = data.find(b"\n", pos, 65_536)
        if stop < 0:
            break
        line = data[pos:stop].rstrip(b"\r")
        safe[pos + len(line) : stop + 1] = data[pos + len(line) : stop + 1]
        if not line:
            break
        field, separator, raw = line.partition(b":")
        name = HEADER_NAMES.get(field.lower())
        if name and separator:
            safe[pos : pos + len(field) + 1] = field + b":"
            value = raw.strip(b" \t")
            if name == "Host" and re.fullmatch(
                rb"[a-zA-Z0-9.-]{1,253}(?::\d{1,5})?", value
            ):
                safe[pos:stop] = data[pos:stop]
                headers[name] = value.decode("ascii")
            else:
                headers[name] = "****"
        pos = stop + 1
    return summary, http


def _inspect_tcp(data, ports):
    # Start with no plaintext. Incomplete islands, bodies and unfamiliar values stay masked.
    safe = bytearray(b"*" * len(data))
    details = {}
    if ports & CLEAR_PORTS and EXPOSURE.search(data):
        details["cleartext"] = True
    parsed = _http(data, safe)
    if parsed:
        summary, details["http"] = parsed
        return bytes(safe), "HTTP", summary, details
    try:
        if data.startswith(b"\x16\x03"):
            hello = _client_hello(data)
            details["tls"] = hello
            safe[:11] = data[:11]
            return (
                bytes(safe),
                "TLS",
                "ClientHello · " + (hello["sni"] or "SNI 없음"),
                details,
            )
        if 53 in ports:
            length = int.from_bytes(data[:2], "big")
            _check(length + 2 <= len(data))
            dns, end = _dns_question(data[2 : 2 + length])
            details["dns"] = dns
            safe[: end + 2] = data[: end + 2]
            return bytes(safe), "DNS", f"{dns['qname']} · {dns['qtype']}", details
    except ValueError:
        details["incomplete"] = True
    return bytes(safe), None, "", details


def _arp(packet, data, pos):
    _check(pos + 28 <= len(data))
    hw, net, hlen, plen, op = unpack_from("!HHBBH", data, pos)
    _check((hw, net, hlen, plen) == (1, 0x0800, 6, 4))
    src = str(IPv4Address(data[pos + 14 : pos + 18]))
    dst = str(IPv4Address(data[pos + 24 : pos + 28]))
    arp = {
        "operation": op,
        "sender_ip": src,
        "sender_mac": data[pos + 8 : pos + 14].hex(":"),
        "target_ip": dst,
        "target_mac": data[pos + 18 : pos + 24].hex(":"),
    }
    packet["_meta"].update(arp=arp, transport="ARP")
    packet.update(
        src_ip=src, dst_ip=dst, protocol="ARP", info_summary=f"ARP {op} · {src} → {dst}"
    )
    return pos + 28


def _ipv4(packet, data, pos):
    _check(len(data) >= pos + 20)
    ihl = 4 * (data[pos] & 15)
    length, _, fragments, ttl, proto = unpack_from("!HHHBB", data, pos + 2)
    end = pos + length
    _check(data[pos] >> 4 == 4 and 20 <= ihl <= length and end <= len(data))
    _check(not (fragments & 0x3FFF))
    src = str(IPv4Address(data[pos + 12 : pos + 16]))
    dst = str(IPv4Address(data[pos + 16 : pos + 20]))
    transport = {1: "ICMP", 6: "TCP", 17: "UDP"}.get(proto, "IPv4")
    meta = packet["_meta"]
    meta.update(
        transport=transport,
        ipv4={
            "src": src,
            "dst": dst,
            "ihl": ihl,
            "length": length,
            "ttl": ttl,
            "protocol": proto,
        },
    )
    packet.update(
        src_ip=src, dst_ip=dst, protocol=transport, info_summary=f"IPv4 · {proto}"
    )
    pos += ihl
    if proto == 1:
        _check(pos + 4 <= end)
        meta["icmp"] = {"type": data[pos], "code": data[pos + 1]}
        packet["info_summary"] = f"ICMP · type {data[pos]} · code {data[pos + 1]}"
        return pos + 4
    if proto not in (6, 17):
        return pos
    _check(pos + 8 <= end)
    sport, dport = unpack_from("!HH", data, pos)
    ports = f"{sport} → {dport}"
    packet.update(src_port=sport, dst_port=dport, info_summary=ports)
    if proto == 6:
        _check(pos + 20 <= end)
        seq, ack, offset, bits = unpack_from("!IIBB", data, pos + 4)
        start = pos + 4 * (offset >> 4)
        _check(pos + 20 <= start <= end)
        flags = ",".join(f for i, f in enumerate(TCP_FLAGS) if bits & (1 << i))
        meta["tcp"] = {
            "src_port": sport,
            "dst_port": dport,
            "seq": seq,
            "ack": ack,
            "flags": flags,
            "payload_offset": start,
            "payload_length": end - start,
        }
        packet.update(
            tcp_flags=flags, info_summary=f"{ports} · {flags} · {end - start} B"
        )
        # Payload will be redacted once across every segment before any row is returned.
        return end
    (size,) = unpack_from("!H", data, pos + 4)
    _check(8 <= size <= end - pos)
    meta["udp"] = {"src_port": sport, "dst_port": dport, "payload_length": size - 8}
    if 53 in (sport, dport):
        try:
            dns, used = _dns_question(data[pos + 8 : pos + size])
        except ValueError:
            meta["incomplete"] = True
        else:
            meta["dns"] = dns
            packet.update(
                protocol="DNS", info_summary=f"{dns['qname']} · {dns['qtype']}"
            )
            return pos + 8 + used
    return pos + 8


def _dissect_frame(frame: Frame):
    data = frame.data
    _check(len(data) >= 14)
    dst, src = data[:6].hex(":"), data[6:12].hex(":")
    (kind,) = unpack_from("!H", data, 12)
    pos = 14
    tags = []
    while kind in (0x8100, 0x88A8):
        _check(pos + 4 <= len(data) and len(tags) < 2)
        tag, kind = unpack_from("!HH", data, pos)
        tags.append(tag & 0xFFF)
        pos += 4
    ethernet = {"src": src, "dst": dst, "ethertype": kind, "vlan_ids": tags}
    packet = {
        "frame_no": frame.frame_no,
        "timestamp_sec": frame.timestamp_sec,
        "length": frame.length,
        "src_mac": src,
        "dst_mac": dst,
        "src_ip": None,
        "dst_ip": None,
        "src_port": None,
        "dst_port": None,
        "protocol": "Ethernet",
        "info_summary": f"EtherType 0x{kind:04x}",
        "stream_key": None,
        "tcp_flags": None,
        "_meta": {"ethernet": ethernet},
    }
    if kind == 0x0806:
        pos = _arp(packet, data, pos)
    elif kind == 0x0800:
        ip_start = pos
        pos = _ipv4(packet, data, ip_start)
        # Declared options are outside the application payload and may be opaque.
        transport_start = ip_start + packet["_meta"]["ipv4"]["ihl"]
        if transport_start > ip_start + 20:
            data = (
                data[: ip_start + 20]
                + b"*" * (transport_start - ip_start - 20)
                + data[transport_start:]
            )
        tcp = packet["_meta"].get("tcp")
        if tcp and tcp["payload_offset"] > transport_start + 20:
            start, end = transport_start + 20, tcp["payload_offset"]
            data = data[:start] + b"*" * (end - start) + data[end:]
    packet["_raw"] = data[:pos] + b"*" * (len(data) - pos)
    return packet


def analyze_capture(data: bytes) -> dict:
    capture = parse_capture(data)
    packets = []
    for frame in capture.frames:
        try:
            packets.append(_dissect_frame(frame))
        except ValueError:
            capture.warn(
                "계층 헤더 손상 또는 미지원 IPv4 조각으로 건너뛰었습니다.",
                frame.frame_no,
            )
    redact_streams(packets, _inspect_tcp)
    for row in packets:
        meta = row.pop("_meta")
        if meta.get("incomplete"):
            capture.warn(
                "상위 계층이 불완전해 전송 계층까지만 해석했습니다.", row["frame_no"]
            )
        row["app_meta_json"] = json.dumps(
            meta, ensure_ascii=False, separators=(",", ":")
        )
        row["raw_hex"] = row.pop("_raw").hex()
    return {
        "file_format": capture.file_format,
        "packets": packets,
        "findings": hunt(packets),
        "warnings": capture.warnings,
        "warning_count": capture.warning_count,
    }
