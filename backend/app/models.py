"""Public response schemas keep hex payloads out of collection responses."""

from typing import Annotated, Any, Literal

from fastapi import Path
from pydantic import BaseModel

Identifier = Annotated[int, Path(ge=1, le=2**63 - 1)]


class Capture(BaseModel):
    id: int
    filename: str
    file_format: Literal["pcap", "pcapng"]
    packet_count: int
    total_bytes: int
    duration_sec: float
    finding_count: int
    warning_count: int
    warnings: list[str]
    is_seed: bool
    created_at: str


class CaptureList(BaseModel):
    items: list[Capture]


class UploadResult(BaseModel):
    capture_id: int
    packet_count: int
    finding_count: int
    warning_count: int


class PacketRow(BaseModel):
    id: int
    frame_no: int
    timestamp_sec: float
    length: int
    src_ip: str | None
    dst_ip: str | None
    protocol: str
    src_port: int | None
    dst_port: int | None
    tcp_flags: str | None
    stream_key: str | None
    info_summary: str


class PacketPage(BaseModel):
    total: int
    items: list[PacketRow]


class PacketDetail(BaseModel):
    packet: PacketRow
    layers: dict[str, Any]
    raw_hex: str


class Segment(BaseModel):
    direction: Literal["C2S", "S2C"]
    text: str
    hex: str


class Stream(BaseModel):
    stream_key: str
    segments: list[Segment]


class Finding(BaseModel):
    id: int
    capture_id: int
    detector_id: str
    category: str
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    score: float
    src_ip: str | None
    dst_ip: str | None
    summary: str
    metrics: dict[str, Any]


class Findings(BaseModel):
    items: list[Finding]


class TopologyNode(BaseModel):
    id: str
    ip: str
    packets: int
    bytesOut: int
    bytesIn: int
    alertCount: int


class TopologyEdge(BaseModel):
    source: str
    target: str
    protocol: str
    packets: int
    bytes: int
    flagged: bool


class Topology(BaseModel):
    nodes: list[TopologyNode]
    edges: list[TopologyEdge]
