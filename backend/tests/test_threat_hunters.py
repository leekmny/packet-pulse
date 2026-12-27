import json

import pytest

from app.dissector import analyze_capture
from app.seed_pcap_generator import generate_captures
from app.threat_hunters import beacon_metrics, dns_metrics, hunt, shannon_entropy


def row(t, src="10.0.0.1", dst="198.51.100.8", flags="SYN", port=80, size=54, **extra):
    data = {
        "timestamp_sec": t,
        "src_ip": src,
        "dst_ip": dst,
        "tcp_flags": flags,
        "src_port": 12000,
        "dst_port": port,
        "length": size,
        "protocol": "TCP",
        "stream_key": str(t),
        "app_meta_json": '{"transport":"TCP","tcp":{"payload_length":0}}',
    }
    return {**data, **extra}


def test_regular_intervals_and_payload_variance():
    result = beacon_metrics([0, 15, 30, 45, 60, 75], [80] * 6)
    assert result["median"] == 15 and result["mad"] == 0
    assert result["cv_t"] == result["cv_l"] == 0
    assert result["score"] == pytest.approx(0.86)
    varied = beacon_metrics([0, 1, 11, 13, 25, 28], [1, 99, 1, 99, 1, 99])
    assert varied["score"] < 0.72 and varied["cv_t"] > 0.5


def test_entropy_and_ratio():
    assert shannon_entropy("abcd") == 2
    assert shannon_entropy("") == 0
    result = dns_metrics([("abcdefghijklmnopqrstuvwxyz0123456789.unit.example", 16)])
    assert (
        result["max_label"] == 36 and result["unique_ratio"] == result["txt_ratio"] == 1
    )
    assert result["score"] == pytest.approx(0.975)


def test_port_windows_and_ack_ratio():
    def scanned(items):
        return any(f["detector_id"] == "DET_PORTSCAN" for f in hunt(items))

    syns = [row(i, port=60000 + i) for i in range(15)]
    assert scanned(syns)
    assert not scanned(syns[:14])
    assert not scanned(syns[:14] + [row(61, port=60014)])
    replies = [
        row(i + 0.05, "198.51.100.8", "10.0.0.1", "SYN,ACK", 12000, src_port=60000 + i)
        for i in range(6)
    ]
    assert scanned(syns + replies[:5])
    assert not scanned(syns + replies)
    assert scanned([row(i, dst=f"192.0.2.{i + 1}") for i in range(10)])
    assert not scanned(
        [row(i, dst=f"192.0.2.{i + 1}", port=60000 + i) for i in range(10)]
    )


def test_asymmetric_bytes():
    out = [row(1, size=65536)]
    assert not hunt([row(1, size=65535)])
    found = next(f for f in hunt(out) if f["detector_id"] == "DET_EXFIL")
    assert found["score"] == 1
    assert not hunt(out + [row(2, "198.51.100.8", "10.0.0.1", "ACK", size=15000)])
    assert not hunt([row(1, dst="192.168.2.4", size=100000)])


def test_arp_only_distinct_reply_macs_trigger_conflict():
    def arp(last, operation=2):
        meta = {
            "arp": {"operation": operation, "sender_mac": f"02:00:00:00:00:{last:02}"}
        }
        return row(last, protocol="ARP", flags="", app_meta_json=json.dumps(meta))

    assert not hunt([arp(1), arp(1), arp(2, 1)])
    (result,) = hunt([arp(1), arp(2), arp(3)])
    assert result["detector_id"] == "DET_ARP_CONFLICT"
    assert len(json.loads(result["metrics_json"])["sender_macs"]) == 3


def test_beacon_counts_connections_not_tcp_segments():
    sessions = [row(i * 10, flags="ACK") for i in range(6)]
    assert not hunt(sessions[:5])
    assert not hunt([{**r, "stream_key": "one"} for r in sessions])
    (result,) = hunt(sessions)
    assert result["detector_id"] == "DET_BEACON"
    assert result["score"] == pytest.approx(0.86)


def test_dns_duplicate_queries_and_responses_do_not_trigger():
    def question(n, qr=0, qtype=16):
        name = f"abcdefghijklmnopqrstuvwxyz01234567{n}.unit.invalid"
        meta = {"dns": {"qname": name, "qtype": qtype, "qr": qr}}
        return row(n, protocol="DNS", flags="", app_meta_json=json.dumps(meta))

    assert not hunt([question(1)] * 3)
    assert not hunt([question(1, qr=1)])
    assert not hunt([question(1, qtype=1)])
    (result,) = hunt([question(1), question(2, qtype=10)])
    assert result["detector_id"] == "DET_DNS_TUNNEL"


def test_offline_fixtures_detect_only_their_two_families():
    expected = [
        {"DET_BEACON", "DET_DNS_TUNNEL"},
        {"DET_PORTSCAN", "DET_ARP_CONFLICT"},
        {"DET_CLEARTEXT", "DET_EXFIL"},
    ]
    for data, families in zip(generate_captures().values(), expected, strict=True):
        results = analyze_capture(data)["findings"]
        assert {r["detector_id"] for r in results} == families
        assert len(results) == 2
        assert all(
            0 <= f["score"] <= 1 and json.loads(f["metrics_json"]) for f in results
        )
        for result in results:
            if result["detector_id"] == "DET_ARP_CONFLICT":
                assert result["severity"] == "CRITICAL" and result["score"] == 0.95
