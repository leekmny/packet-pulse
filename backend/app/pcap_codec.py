"""In-memory Ethernet capture I/O. No sockets, capture drivers or filesystem paths."""

import math
import struct
from dataclasses import dataclass, field

MAX_BYTES = 20 * 1024 * 1024
MAX_PACKETS = 50_000
NG_HEADER = b"\x0a\x0d\x0d\x0a"
MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}


class CaptureLimitError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Frame:
    frame_no: int
    timestamp_sec: float
    data: bytes = field(repr=False)
    length: int


@dataclass(slots=True)
class Capture:
    file_format: str
    frames: list[Frame] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    count: int = 0
    warning_count: int = 0

    def next_packet(self):
        self.count += 1
        if self.count > MAX_PACKETS:
            raise CaptureLimitError("캡처당 패킷은 50,000개까지 허용됩니다.")

    def warn(self, message, frame_no=None):
        self.warning_count += 1
        if len(self.warnings) < 100:
            self.warnings.append(f"#{frame_no or self.count} · {message}")
        elif len(self.warnings) == 100:
            self.warnings.append("경고 100개 이후의 상세 내용은 생략했습니다.")


def write_pcap(frames, byteorder="<", nanoseconds=False):
    if byteorder not in ("<", ">"):
        raise ValueError("PCAP 바이트 순서를 확인하세요.")
    magic = 0xA1B23C4D if nanoseconds else 0xA1B2C3D4
    scale = 1_000_000_000 if nanoseconds else 1_000_000
    data = bytearray(struct.pack(byteorder + "IHHIIII", magic, 2, 4, 0, 0, 65535, 1))
    for i, (stamp, raw) in enumerate(frames, 1):
        if i > MAX_PACKETS or len(data) + len(raw) + 16 > MAX_BYTES:
            raise CaptureLimitError("PCAP 크기 한도를 초과했습니다.")
        if not 0 <= stamp < 2**32 or len(raw) > 65535:
            raise ValueError("타임스탬프 또는 프레임 크기를 확인하세요.")
        seconds = math.floor(stamp)
        fraction = round((stamp - seconds) * scale)
        if fraction == scale:
            seconds, fraction = seconds + 1, 0
        data.extend(
            struct.pack(byteorder + "IIII", seconds, fraction, len(raw), len(raw))
        )
        data.extend(raw)
    return bytes(data)


def _classic(data):
    if len(data) < 24:
        raise ValueError("PCAP 전역 헤더가 잘렸습니다.")
    order, scale = MAGICS[data[:4]]
    major, minor, _, _, snap, network = struct.unpack_from(order + "HHIIII", data, 4)
    if (major, minor) != (2, 4) or network & 0xFFFF != 1 or not snap:
        raise ValueError("Ethernet PCAP 2.4 헤더를 확인하세요.")
    capture = Capture("pcap")
    pos = 24
    while pos < len(data):
        capture.next_packet()
        if len(data) - pos < 16:
            capture.warn("레코드 헤더가 잘렸습니다.")
            break
        seconds, fraction, size, original = struct.unpack_from(
            order + "IIII", data, pos
        )
        pos += 16
        if size > len(data) - pos:
            capture.warn("선언된 패킷 길이보다 남은 바이트가 적습니다.")
            break
        if not size or size > min(original, snap) or fraction >= scale:
            capture.warn("잘못된 패킷 길이 또는 시각입니다.")
        else:
            capture.frames.append(
                Frame(
                    capture.count,
                    seconds + fraction / scale,
                    data[pos : pos + size],
                    original,
                )
            )
        pos += size
    return capture


def _interface(order, body):
    if len(body) < 8:
        raise ValueError("PCAPNG 인터페이스 헤더가 잘렸습니다.")
    network, _, snap = struct.unpack_from(order + "HHI", body)
    scale, offset, pos = 1_000_000, 0, 8
    while pos + 4 <= len(body):
        kind, length = struct.unpack_from(order + "HH", body, pos)
        pos += 4
        if kind == 0:
            break
        if pos + length > len(body):
            raise ValueError("PCAPNG 인터페이스 옵션 길이가 잘못되었습니다.")
        if kind == 9 and length == 1:
            resolution = body[pos]
            scale = (2 if resolution & 0x80 else 10) ** (resolution & 0x7F)
        if kind == 14 and length == 8:
            (offset,) = struct.unpack_from(order + "q", body, pos)
        pos += (length + 3) & ~3
    return network, snap, scale, offset


def _pcapng(data):
    capture = Capture("pcapng")
    pos = blocks = 0
    order = None
    interfaces = []
    while pos < len(data):
        blocks += 1
        if blocks > 150_000:
            raise CaptureLimitError("PCAPNG 블록이 너무 많습니다.")
        if len(data) - pos < 12:
            if not pos:
                raise ValueError("PCAPNG 섹션 헤더가 잘렸습니다.")
            capture.warn("블록 헤더가 잘렸습니다.")
            break
        if data[pos : pos + 4] == NG_HEADER:
            order = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}.get(
                data[pos + 8 : pos + 12]
            )
            if not order:
                raise ValueError("PCAPNG 바이트 순서를 확인하세요.")
            interfaces = []
        kind, length = struct.unpack_from(order + "II", data, pos)
        if length < 12 or length % 4 or length > len(data) - pos:
            if not pos:
                raise ValueError("PCAPNG 섹션 길이가 잘못되었습니다.")
            capture.warn("잘못되었거나 잘린 블록입니다.")
            break
        end = pos + length
        if struct.unpack_from(order + "I", data, end - 4)[0] != length:
            raise ValueError("PCAPNG 블록의 앞뒤 길이가 다릅니다.")
        body = memoryview(data)[pos + 8 : end - 4]
        pos = end
        if kind == 0x0A0D0D0A:
            if len(body) < 16 or struct.unpack_from(order + "H", body, 4)[0] != 1:
                raise ValueError("PCAPNG 섹션 버전이 잘못되었습니다.")
        elif kind == 1:
            if len(interfaces) >= 4096:
                raise CaptureLimitError("인터페이스 수가 너무 많습니다.")
            interfaces.append(_interface(order, body))
        elif kind == 6:
            capture.next_packet()
            if len(body) < 20:
                capture.warn("EPB 헤더가 잘렸습니다.")
                continue
            index, hi, lo, size, original = struct.unpack_from(order + "IIIII", body)
            if (
                index >= len(interfaces)
                or not size
                or size > min(len(body) - 20, original)
            ):
                capture.warn("EPB 인터페이스 또는 패킷 길이 오류입니다.")
                continue
            network, snap, scale, offset = interfaces[index]
            if network != 1 or (snap and size > snap):
                capture.warn("Ethernet 인터페이스와 캡처 길이를 확인하세요.")
                continue
            stamp = offset + ((hi << 32) | lo) / scale
            capture.frames.append(
                Frame(capture.count, stamp, bytes(body[20 : 20 + size]), original)
            )
        elif kind in {2, 3}:
            capture.next_packet()
            capture.warn("이 패킷 블록 형식은 지원하지 않습니다.")
    return capture


def parse_capture(data: bytes) -> Capture:
    if len(data) > MAX_BYTES:
        raise CaptureLimitError("파일당 20 MB까지 허용됩니다.")
    data = bytes(data)
    if data[:4] in MAGICS:
        return _classic(data)
    if data[:4] == NG_HEADER:
        return _pcapng(data)
    raise ValueError("PCAP 또는 PCAPNG 매직 바이트를 확인하세요.")
