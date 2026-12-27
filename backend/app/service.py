"""Offline analysis and shared CLI/API operations.

Only the dissector's redacted projection crosses the SQLite boundary. The file
writer is private to seed() and receives only locally generated fixture bytes.
"""

import json
import os
import unicodedata
from collections import defaultdict
from pathlib import Path

from .bpf_filter import compile_filter
from .database import ROOT, connection, init_db
from .pcap_codec import MAGICS, MAX_BYTES, MAX_PACKETS, NG_HEADER, CaptureLimitError

PACKET_COLUMNS = (
    "frame_no",
    "timestamp_sec",
    "length",
    "src_mac",
    "dst_mac",
    "src_ip",
    "dst_ip",
    "protocol",
    "src_port",
    "dst_port",
    "tcp_flags",
    "stream_key",
    "info_summary",
    "app_meta_json",
    "raw_hex",
)
SUMMARY_COLUMNS = (
    "id",
    "frame_no",
    "timestamp_sec",
    "length",
    "src_ip",
    "dst_ip",
    "protocol",
    "src_port",
    "dst_port",
    "tcp_flags",
    "stream_key",
    "info_summary",
)
FINDING_COLUMNS = (
    "detector_id",
    "category",
    "severity",
    "score",
    "src_ip",
    "dst_ip",
    "summary",
    "metrics_json",
)


class CaptureError(ValueError):
    def __init__(self, message: str, code="INVALID_CAPTURE", status=400):
        self.code = code
        self.status = status
        self.message = message
        super().__init__(message)


def _decode(filename: str, data: bytes):
    if len(data) > MAX_BYTES:
        raise CaptureError("20 MB 이하의 파일을 선택하세요.", "FILE_TOO_LARGE", 413)
    # Client filenames are display metadata, never paths passed to the filesystem.
    name = filename.replace("\\", "/").rsplit("/", 1)[-1]
    suffix = Path(name).suffix.lower()
    if (
        suffix not in {".pcap", ".pcapng"}
        or len(name) > 255
        or any(unicodedata.category(ch).startswith("C") for ch in name)
    ):
        raise CaptureError("PCAP 또는 PCAPNG 파일을 선택하세요.", "INVALID_FILENAME")
    if suffix == ".pcap" and (len(data) < 24 or data[:4] not in MAGICS):
        raise CaptureError("PCAP 헤더와 파일 확장자를 확인하세요.")
    if suffix == ".pcapng" and (len(data) < 28 or data[:4] != NG_HEADER):
        raise CaptureError("PCAPNG 헤더와 파일 확장자를 확인하세요.")
    from .dissector import analyze_capture

    try:
        result = analyze_capture(data)
    except CaptureLimitError as exc:
        raise CaptureError(str(exc), "PACKET_LIMIT", 413) from exc
    except ValueError as exc:
        raise CaptureError("파일 헤더와 캡처 형식을 확인하세요.") from exc
    if len(result["packets"]) > MAX_PACKETS:
        raise CaptureError("패킷 수가 50,000개를 초과했습니다.", "PACKET_LIMIT", 413)
    return name, result


def _persist(db, name, result, *, is_seed=False, existing=None):
    packets = result["packets"]
    findings = result["findings"]
    warnings = result["warnings"]
    total = sum(item["length"] for item in packets)
    times = [item["timestamp_sec"] for item in packets]
    duration = max(times) - min(times) if times else 0.0
    # The codec retains a bounded preview and counts all omitted warnings.
    warning_count = result.get("warning_count", len(warnings))
    values = (
        name,
        result["file_format"],
        len(packets),
        total,
        duration,
        len(findings),
        warning_count,
        json.dumps(warnings, ensure_ascii=False),
        is_seed,
    )
    if existing is None:
        capture_id = db.execute(
            """
            INSERT INTO captures(filename,file_format,packet_count,total_bytes,duration_sec,
                                 finding_count,warning_count,warnings_json,is_seed)
            VALUES(?,?,?,?,?,?,?,?,?)
        """,
            values,
        ).lastrowid
    else:
        capture_id = existing
        db.execute("DELETE FROM packets WHERE capture_id=?", (capture_id,))
        db.execute("DELETE FROM hunting_findings WHERE capture_id=?", (capture_id,))
        db.execute(
            """
            UPDATE captures SET filename=?, file_format=?, packet_count=?, total_bytes=?,
                duration_sec=?, finding_count=?, warning_count=?, warnings_json=?, is_seed=?,
                created_at=datetime('now') WHERE id=? AND is_seed=1
        """,
            (*values, capture_id),
        )
    for table, columns, rows in (
        ("packets", PACKET_COLUMNS, packets),
        ("hunting_findings", FINDING_COLUMNS, findings),
    ):
        # Identifiers come only from the static schema above. All values are bound.
        sql = f"INSERT INTO {table}(capture_id,{','.join(columns)}) VALUES(?{',?' * len(columns)})"
        db.executemany(
            sql, ((capture_id, *(row[key] for key in columns)) for row in rows)
        )
    return {
        "capture_id": capture_id,
        "packet_count": len(packets),
        "finding_count": len(findings),
        "warning_count": warning_count,
    }


def analyze(filename: str, data: bytes):
    name, result = _decode(filename, data)
    with connection(write=True) as db:
        return _persist(db, name, result)


def _capture(row):
    data = dict(row)
    data["warnings"] = json.loads(data.pop("warnings_json"))
    data["is_seed"] = bool(data["is_seed"])
    return data


def _require_capture(db, capture_id):
    row = db.execute("SELECT * FROM captures WHERE id=?", (capture_id,)).fetchone()
    if row is None:
        raise CaptureError("캡처를 찾을 수 없습니다.", "CAPTURE_NOT_FOUND", 404)
    return _capture(row)


def captures():
    with connection() as db:
        return [
            _capture(row) for row in db.execute("SELECT * FROM captures ORDER BY id")
        ]


def seed(force: bool = False):
    from .seed_pcap_generator import generate_captures

    init_db()
    directory = Path(
        os.getenv("PACKETPULSE_CAPTURE_DIR") or ROOT / "data" / "captures"
    ).resolve()
    directory.mkdir(exist_ok=True, parents=True)
    generated = generate_captures()
    with connection(write=True) as db:
        existing = {
            r["filename"]: r["id"]
            for r in db.execute("SELECT id,filename FROM captures WHERE is_seed=1")
        }
        for name, data in sorted(generated.items()):
            path = directory / name
            if path.is_symlink() or path.resolve().parent != directory:
                raise CaptureError("합성 파일 경로를 확인하세요.", "INVALID_SEED_PATH")
            if path.exists():
                if (
                    not path.is_file()
                    or path.stat().st_size != len(data)
                    or path.read_bytes() != data
                ):
                    raise CaptureError(
                        "기존 파일을 보존했습니다. 빈 합성 캡처 폴더를 지정하세요.",
                        "SEED_CONFLICT",
                    )
            else:
                with path.open("xb") as stream:
                    stream.write(data)
            if force or name not in existing:
                _persist(
                    db, *_decode(name, data), is_seed=True, existing=existing.get(name)
                )
        return [
            _capture(row)
            for row in db.execute("SELECT * FROM captures WHERE is_seed=1 ORDER BY id")
        ]


def _matching(db, capture_id, expression):
    predicate = compile_filter(expression)
    if not expression.strip():
        fields = ",".join(SUMMARY_COLUMNS)
        yield from db.execute(
            f"SELECT {fields} FROM packets WHERE capture_id=? ORDER BY frame_no",
            (capture_id,),
        )
        return
    for row in db.execute(
        "SELECT * FROM packets WHERE capture_id=? ORDER BY frame_no", (capture_id,)
    ):
        item = dict(row)
        layers = json.loads(item["app_meta_json"] or "{}")
        item.update(transport=layers.get("transport"), layers=layers, app_meta=layers)
        if predicate(item):
            yield {key: item[key] for key in SUMMARY_COLUMNS}


def packets(capture_id: int, filter: str = "", limit: int = 200, offset: int = 0):
    if limit < 1 or limit > 1000 or offset < 0 or offset > 2**63 - 1:
        raise CaptureError("조회 범위를 확인하세요.", "INVALID_PAGE")
    with connection() as db:
        capture = _require_capture(db, capture_id)
        if not filter:
            fields = ",".join(SUMMARY_COLUMNS)
            page = db.execute(
                f"SELECT {fields} FROM packets WHERE capture_id=? ORDER BY frame_no LIMIT ? OFFSET ?",
                (capture_id, limit, offset),
            )
            return {
                "total": capture["packet_count"],
                "items": [dict(row) for row in page],
            }
        items, total = [], 0
        for row in _matching(db, capture_id, filter):
            if offset <= total < offset + limit:
                items.append(dict(row))
            total += 1
        return {"total": total, "items": items}


def packet(capture_id: int, frame_no: int):
    with connection() as db:
        _require_capture(db, capture_id)
        row = db.execute(
            "SELECT * FROM packets WHERE capture_id=? AND frame_no=?",
            (capture_id, frame_no),
        ).fetchone()
        if row is None:
            raise CaptureError(
                "이 캡처에 해당 프레임이 없습니다.", "FRAME_NOT_FOUND", 404
            )
        return {
            "packet": {key: row[key] for key in SUMMARY_COLUMNS},
            "layers": json.loads(row["app_meta_json"] or "{}"),
            "raw_hex": row["raw_hex"],
        }


def stream(capture_id: int, stream_key: str):
    from .stream_reassembler import follow_stream

    with connection() as db:
        _require_capture(db, capture_id)
        rows = db.execute(
            "SELECT * FROM packets WHERE capture_id=? AND stream_key=? ORDER BY frame_no",
            (capture_id, stream_key),
        )
        packets = [dict(row) for row in rows]
    if not packets:
        raise CaptureError(
            "이 캡처에 해당 TCP 스트림이 없습니다.", "STREAM_NOT_FOUND", 404
        )
    return {"stream_key": stream_key, "segments": follow_stream(packets)}


def _findings(db, capture_id):
    result = []
    for row in db.execute(
        "SELECT * FROM hunting_findings WHERE capture_id=? ORDER BY score DESC, id",
        (capture_id,),
    ):
        finding = dict(row)
        finding["metrics"] = json.loads(finding.pop("metrics_json"))
        result.append(finding)
    return result


def findings(capture_id: int):
    with connection() as db:
        _require_capture(db, capture_id)
        return _findings(db, capture_id)


ALERT_PROTOCOLS = {
    "DET_DNS_TUNNEL": {"DNS"},
    "DET_PORTSCAN": {"TCP"},
    "DET_CLEARTEXT": {"TCP", "HTTP"},
    "DET_ARP_CONFLICT": {"ARP"},
}


def _graph(rows, alerts):
    by_pair = defaultdict(list)
    nodes, edges = {}, {}
    for row in rows:
        src, dst, protocol = row["src_ip"], row["dst_ip"], row["protocol"]
        if not src or not dst:
            continue
        # Preserve first-seen order between exports, even across processes.
        for ip in dict.fromkeys((src, dst)):
            if ip not in nodes:
                nodes[ip] = {
                    "id": ip,
                    "ip": ip,
                    "packets": 0,
                    "bytesOut": 0,
                    "bytesIn": 0,
                    "alertCount": 0,
                }
            nodes[ip]["packets"] += 1
        nodes[src]["bytesOut"] += row["length"]
        nodes[dst]["bytesIn"] += row["length"]
        key = src, dst, protocol
        if key not in edges:
            edges[key] = {
                "source": src,
                "target": dst,
                "protocol": protocol,
                "packets": 0,
                "bytes": 0,
                "flagged": False,
            }
            by_pair[src, dst].append(edges[key])
        edges[key]["packets"] += 1
        edges[key]["bytes"] += row["length"]
    # A filtered graph counts only findings on visible edges. Count one
    # multi-destination finding once per affected host.
    for alert in alerts:
        src = alert["src_ip"]
        protocols = ALERT_PROTOCOLS.get(alert["detector_id"])
        touched = set()
        for dst in {alert["dst_ip"], *alert["metrics"].get("dst_ips", [])}:
            for edge in by_pair.get((src, dst), ()):
                if protocols is None or edge["protocol"] in protocols:
                    edge["flagged"] = True
                    touched.update((src, dst))
        for ip in touched:
            nodes[ip]["alertCount"] += 1
    return {"nodes": list(nodes.values()), "edges": list(edges.values())}


def topology(capture_id: int, filter: str = ""):
    with connection() as db:
        _require_capture(db, capture_id)
        return _graph(_matching(db, capture_id, filter), _findings(db, capture_id))


def export_capture(capture_id: int):
    """Export masked summaries in a single read transaction, excluding frame bytes."""
    with connection() as db:
        capture = _require_capture(db, capture_id)
        alerts = _findings(db, capture_id)
        rows = [dict(item) for item in _matching(db, capture_id, "")]
        return {
            "capture": capture,
            "findings": alerts,
            "topology": _graph(rows, alerts),
            "packets": rows,
        }
