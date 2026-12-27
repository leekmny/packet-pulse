"""Predicates operate on sanitized metadata, with no kernel BPF or native driver."""

import pytest

from app.bpf_filter import FilterError, compile_filter, parse_filter

TLS = {
    "protocol": "TLS",
    "transport": "TCP",
    "src_ip": "10.0.0.9",
    "dst_ip": "10.0.0.100",
    "src_port": 50123,
    "dst_port": 443,
    "length": 154,
    "raw_hex": "안내 only".encode().hex(),
    "info_summary": "Client Hello test.local",
}
DNS = {
    "protocol": "DNS",
    "transport": "UDP",
    "src_port": 53,
    "dst_port": 50002,
    "length": 88,
}
ARP = {"protocol": "ARP", "length": 42}


@pytest.mark.parametrize(
    "query,expected",
    [
        ("", [1, 1, 1]),
        ("   \t ", [1, 1, 1]),
        ("tcp and port == 443", [1, 0, 0]),
        ("tls and TCP", [1, 0, 0]),
        ("dns or arp and not udp", [0, 1, 1]),
        ("TLS or dns and arp", [1, 0, 0]),
        ("(tls or dns) and arp", [0, 0, 0]),
        ("not not tls", [1, 0, 0]),
        ("not (tcp or udp)", [0, 0, 1]),
        ("udp.port == 53", [0, 1, 0]),
        ("tcp.port >= 50000", [1, 0, 0]),
        ("tcp.port <= 443", [1, 0, 0]),
        ("port != 443", [0, 1, 0]),
        ("port < 100", [0, 1, 0]),
        ("port > 50122", [1, 0, 0]),
        ("ip.addr == 10.0.0.9", [1, 0, 0]),
        ("ip.addr != 10.0.0.100", [0, 0, 0]),
        ("ip.src < 10.0.0.10", [1, 0, 0]),
        ("ip.dst >= 10.0.0.99", [1, 0, 0]),
        ("len >= 88 and len < 154", [0, 1, 0]),
        ('contains == "client hello"', [1, 0, 0]),
        ("contains == '안내'", [1, 0, 0]),
        ('contains != "test.local"', [0, 1, 1]),
    ],
)
def test_examples(query, expected):
    compiled = compile_filter(query)
    assert [compiled(row) for row in (TLS, DNS, ARP)] == [bool(x) for x in expected]


def test_nested_binary_and_fallback_protocol():
    database_packet = {"protocol": "DNS", "app_meta_json": '{"transport":"TCP"}'}
    assert compile_filter("dns and tcp and not udp")(database_packet)
    assert compile_filter("tcp and http")({"protocol": "HTTP"})
    assert compile_filter("icmp and not tcp")({"protocol": "ICMP"})
    assert compile_filter("arp")({"protocol": "arp"})
    assert compile_filter('contains == "a\\"b"')({"info_summary": 'a"b'})
    assert not compile_filter("tcp.port != 80")({"protocol": "UDP", "src_port": 8080})


@pytest.mark.parametrize(
    "bad",
    [
        "len == -1",
        "port == 65536",
        "len > 1.2",
        "tcp and",
        "udp tcp",
        "()",
        "not",
        "(dns or tcp",
        "dns or tcp)",
        "ip.src == 10.0.0.999",
        "port = 53",
        "port",
        "dst.port == 80",
        "http()",
        "tcp | udp",
        "contains == ''",
        'contains == "x',
        "len == 1; other",
        "a" * 513,
        "not " * 17 + "tcp",
        "(" * 17 + "tcp" + ")" * 17,
        "tcp\x00",
        "port == １２",
        "contains == '\udfff'",
    ],
)
def test_invalid_input_has_offset(bad):
    with pytest.raises(FilterError) as error:
        compile_filter(bad)
    assert 0 <= error.value.position <= len(bad)


def test_depth_and_length_limits_are_inclusive():
    assert compile_filter("(" * 16 + "tcp" + ")" * 16)(TLS)
    assert compile_filter("not " * 16 + "tcp")(TLS)
    assert compile_filter("tls" + " " * 509)(TLS)
    assert parse_filter("tcp or arp and not dns").kind == "or"
    with pytest.raises(FilterError) as error:
        compile_filter("tcp and ?")
    assert error.value.position == 8
