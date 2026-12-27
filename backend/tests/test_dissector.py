import hashlib
import json
import struct

import pytest

from app.dissector import analyze_capture
from app.pcap_codec import parse_capture, write_pcap
from app.seed_pcap_generator import generate_captures, sample_tcp
from app.stream_reassembler import follow_stream


def decode(frames):
    return analyze_capture(write_pcap(list(enumerate(frames, 1))))


def test_deterministic_synthetic_frames_and_layers():
    samples = generate_captures()
    assert samples == generate_captures()
    assert [len(parse_capture(b).frames) for b in samples.values()] == [220, 160, 190]
    captures = [analyze_capture(data) for data in samples.values()]
    assert not any(c["warnings"] for c in captures)
    tls = [p for p in captures[0]["packets"] if p["protocol"] == "TLS"]
    assert len(tls) == 48
    meta = json.loads(tls[0]["app_meta_json"])
    assert {"ethernet", "ipv4", "tcp", "tls"} <= meta.keys()
    hello = meta["tls"]
    assert hello["sni"].endswith(".example")
    assert hello["cipher_suites"] == [4865, 4866]
    assert hello["extensions"] == [0, 10, 11]
    assert hello["elliptic_curves"] == [29, 23]
    assert hello["ec_point_formats"] == [0]
    literal = b"771,4865-4866,0-10-11,29-23,0"
    assert (
        hello["fingerprint"] == hashlib.md5(literal, usedforsecurity=False).hexdigest()
    )
    dns = [
        json.loads(p["app_meta_json"])
        for p in captures[0]["packets"]
        if p["protocol"] == "DNS"
    ]
    assert len(dns) == 160
    assert sum(1 for row in dns if row["dns"]["qtype"] == 16) == 16
    assert all(row["dns"]["qname"] and "udp" in row for row in dns)
    arp = [p for p in captures[1]["packets"] if p["protocol"] == "ARP"]
    assert len(arp) == 4 and len({p["src_mac"] for p in arp}) == 2


def test_reassembly_reorders_masks_and_deduplicates():
    prefix = b"GET /index?token="
    secret = b"MASKME-SAMPLE"
    data = prefix + secret + b" HTTP/1.1\r\nHost: unit.example\r\nAuthori"
    tail = (
        b"zation: Basic "
        + secret
        + b"\r\nCookie: session="
        + secret
        + b"\r\n\r\npassword="
        + secret
    )
    frames = [
        sample_tcp(tail, seq=100 + len(data)),
        sample_tcp(data, seq=100),
        sample_tcp(tail, seq=100 + len(data)),
        sample_tcp(
            b"HTTP/1.1 200 OK\r\nSet-Cookie: " + secret + b"\r\n\r\n", reverse=True
        ),
    ]
    result = decode(frames)
    assert not result["warnings"]
    assert "DET_CLEARTEXT" in {f["detector_id"] for f in result["findings"]}
    packets = result["packets"]
    assert len({p["stream_key"] for p in packets}) == 1
    segments = follow_stream(packets)
    assert {s["direction"] for s in segments} == {"C2S", "S2C"}
    request = next(s for s in segments if s["direction"] == "C2S")
    assert len(bytes.fromhex(request["hex"])) == len(data + tail)
    assert "GET /index" in request["text"] and "unit.example" in request["text"]
    for item in [result, segments]:
        assert secret.decode() not in json.dumps(item)
        assert secret.hex() not in json.dumps(item)
    assert all(len(p["raw_hex"]) == len(raw) * 2 for p, raw in zip(packets, frames))


@pytest.mark.parametrize("gap", [0, 3, 2**30])
def test_remainder_after_a_gap_is_never_disclosed(gap):
    secret = b"MASKME-SAMPLE"
    head = b"GET / HTTP/1.1\r\nAuthorization: Basic "
    rows = decode([sample_tcp(head), sample_tcp(secret, seq=100 + len(head) + gap)])[
        "packets"
    ]
    assert all(secret not in bytes.fromhex(p["raw_hex"]) for p in rows)
    assert sum(len(seg["hex"]) for seg in follow_stream(rows)) <= 2 * (
        len(head) + len(secret)
    )


def test_ihl_damage_drops_frame_only_and_never_echoes_raw_tail():
    invalid = bytearray(sample_tcp(b"PRIVATE"))
    invalid[14] = 0x44
    result = decode([bytes(invalid), sample_tcp(b"GET / HTTP/1.1\r\n\r\n")])
    assert result["warnings"] and [p["frame_no"] for p in result["packets"]] == [2]
    assert "PRIVATE" not in json.dumps(result)


def test_u32_sequence_wrap():
    head = b"GET / HTTP/1.1\r\n"
    packets = decode(
        [
            sample_tcp(head, seq=2**32 - len(head)),
            sample_tcp(b"Host: unit.example\r\n\r\n", seq=0),
        ]
    )["packets"]
    segments = follow_stream(packets)
    assert len(segments) == 1
    assert "unit.example" in segments[0]["text"]


def test_warning_count_survives_detail_truncation():
    result = decode([b"broken"] * 120 + [sample_tcp(b"")])
    assert result["warning_count"] == 120
    assert len(result["warnings"]) == 101 and "100" in result["warnings"][-1]
    assert [p["frame_no"] for p in result["packets"]] == [121]


def test_vlan_icmp_and_padding():
    frame = bytearray(sample_tcp(b"")[:34])
    frame[23] = 1
    frame[16:18] = struct.pack("!H", 28)
    frame[12:12] = b"\x81\x00\x00\xa0"
    frame.extend(b"\x08" + bytes(7) + b"ignored-padding")
    packet = decode([bytes(frame)])["packets"][0]
    meta = json.loads(packet["app_meta_json"])
    assert packet["protocol"] == "ICMP" and meta["icmp"] == {"type": 8, "code": 0}
    assert meta["ethernet"]["vlan_ids"] == [160]
    assert b"ignored-padding" not in bytes.fromhex(packet["raw_hex"])


def test_tls_contiguous_split_and_truncation():
    frame = parse_capture(next(iter(generate_captures().values()))).frames[0].data
    hello = frame[54:]
    parts = [
        sample_tcp(hello[:40], dport=443),
        sample_tcp(hello[40:], seq=140, dport=443),
    ]
    complete = decode(parts)
    assert not complete["warnings"]
    assert [p["protocol"] for p in complete["packets"]] == ["TLS", "TLS"]
    result = decode(parts[:1])
    assert result["warning_count"] == 1
    assert result["packets"][0]["protocol"] == "TCP"
    assert bytes.fromhex(result["packets"][0]["raw_hex"])[54:] == b"*" * 40


def test_dns_bounded_pointer_loop_and_well_formed_question():
    head = struct.pack("!HHHHHH", 1, 0x100, 1, 0, 0, 0)
    for label, expected in [(b"\xc0\x0c", "TCP"), (b"\x04demo\0", "DNS")]:
        data = head + label + struct.pack("!HH", 1, 1)
        result = decode([sample_tcp(struct.pack("!H", len(data)) + data, dport=53)])
        assert result["packets"][0]["protocol"] == expected
        assert result["warning_count"] == int(expected == "TCP")


def test_opaque_header_options_are_never_persisted():
    frame = bytearray(sample_tcp(b"GET /index HTTP/1.1\r\n\r\n"))
    frame[14] = 0x47
    frame[46] = 0x70
    frame[16:18] = struct.pack("!H", len(frame) - 14 + 16)
    frame[54:54] = b"opaque-A"
    frame[34:34] = b"opaque-B"
    item = decode([bytes(frame)])["packets"][0]
    assert item["protocol"] == "HTTP"
    assert b"opaque-" not in bytes.fromhex(item["raw_hex"])


@pytest.mark.parametrize("port", [80, 8080, 21, 23, 443])
def test_cleartext_design_ports_only_but_redact_everywhere(port):
    data = b'{"password":"synthetic-value"}'
    result = decode([sample_tcp(data, dport=port)])
    assert b"synthetic-value" not in bytes.fromhex(result["packets"][0]["raw_hex"])
    assert bool(result["findings"]) == (port != 443)
