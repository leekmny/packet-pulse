import struct

import pytest

from app.pcap_codec import CaptureLimitError, parse_capture, write_pcap


@pytest.mark.parametrize("order", ["<", ">"])
@pytest.mark.parametrize("nanos", [False, True])
def test_classic_roundtrip(order, nanos):
    original = [(2.5, bytes(range(100))), (3.000012, b"x" * 64)]
    capture = parse_capture(write_pcap(original, order, nanos))
    assert not capture.warnings and capture.file_format == "pcap"
    assert [(f.timestamp_sec, f.data) for f in capture.frames] == original
    assert [f.frame_no for f in capture.frames] == [1, 2]


def section(order, frame, resolution=6):
    def pack(pattern, *items):
        return struct.pack(order + pattern, *items)

    def block(kind, data):
        size = 12 + len(data)
        return pack("II", kind, size) + data + pack("I", size)

    shb = block(0x0A0D0D0A, pack("IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = block(1, pack("HHIHHB3xI", 1, 0, 65535, 9, 1, resolution, 0))
    epb = block(
        6,
        pack("IIIII", 0, 0, 512, len(frame), len(frame))
        + frame
        + bytes(-len(frame) % 4),
    )
    return shb + idb + epb


def test_pcapng_multiple_section_endian_padding_and_resolution():
    capture = parse_capture(section(">", b"B" * 17, 0x8A) + section("<", b"L" * 18))
    assert not capture.warnings and capture.file_format == "pcapng"
    a, b = capture.frames
    assert a.data == b"B" * 17 and a.timestamp_sec == 0.5
    assert b.data == b"L" * 18 and b.timestamp_sec == 0.000512


def test_truncated_records_are_warnings_and_dont_poison_neighbors():
    first = write_pcap([(1.0, b"p" * 64)])
    capture = parse_capture(first + first[24:-1])
    assert capture.warnings and len(capture.frames) == 1
    assert parse_capture(section("<", b"L" * 64)[:-8]).warnings
    with pytest.raises(ValueError):
        parse_capture(b"bad")
    with pytest.raises(ValueError):
        parse_capture(first[:23])


def test_input_and_packet_limits():
    with pytest.raises(CaptureLimitError):
        parse_capture(bytes(20 * 1024 * 1024 + 1))
    with pytest.raises(CaptureLimitError):
        parse_capture(write_pcap([]) + struct.pack("<IIII", 0, 0, 0, 0) * 50_001)


def test_empty_header_and_bad_snaplen():
    assert not parse_capture(write_pcap([])).frames
    with pytest.raises(ValueError):
        parse_capture(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 0, 1))
