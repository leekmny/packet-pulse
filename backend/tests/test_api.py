"""Exercise the HTTP boundary without binding a port or reading a user's capture."""

import asyncio
import json
import sqlite3
import struct
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

PCAP_HEADER = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
NG_HEADER = struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28)
NG_INTERFACE = struct.pack("<IIHHII", 1, 20, 1, 0, 65535, 20)


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("PACKETPULSE_DB_PATH", str(tmp_path / "pulse.db"))
    monkeypatch.setenv("PACKETPULSE_CAPTURE_DIR", str(tmp_path / "fixtures"))
    from app.main import app

    with TestClient(app) as api:
        yield api


def upload(client, filename, data, **kwargs):
    return client.post(
        "/api/captures/upload", files={"file": (filename, data)}, **kwargs
    )


def test_empty_library_and_missing_details(client):
    assert client.get("/api/health").json() == {"status": "ok", "captures": 0}
    assert client.get("/api/captures").json() == {"items": []}
    for suffix in ("packets", "packets/1", "topology", "findings", "streams/missing"):
        response = client.get("/api/captures/999/" + suffix)
        assert response.status_code == 404
        assert response.json()["error"]["code"] == "CAPTURE_NOT_FOUND"
    for field in ("limit=0", "limit=1001", "offset=-1", "offset=invalid"):
        assert client.get("/api/captures/1/packets?" + field).status_code == 400
    assert client.get("/api/captures/9223372036854775808/findings").status_code == 400


@pytest.mark.parametrize(
    "name,data",
    [
        ("none.pcap", b""),
        ("bad.pcap", b"private text"),
        ("test.exe", PCAP_HEADER),
        ("test.pcapng", PCAP_HEADER),
        ("short.pcap", PCAP_HEADER[:4]),
        ("test.pcap", NG_HEADER),
        ("file.pcap.txt", PCAP_HEADER),
    ],
)
def test_invalid_formats_are_not_persisted(client, name, data):
    response = upload(client, name, data)
    assert response.status_code == 400
    assert "private text" not in response.text and response.json()["error"]["message"]
    assert client.get("/api/captures").json() == {"items": []}


def test_single_file_local_upload_only(client):
    route = "/api/captures/upload"
    assert client.post(route, json={"file": "missing"}).status_code == 400
    assert (
        client.post(route, files={"extra": ("x.pcap", PCAP_HEADER)}).status_code == 400
    )
    assert (
        client.post(route, files=[("file", ("x.pcap", PCAP_HEADER))] * 2).status_code
        == 400
    )
    assert (
        upload(
            client, "x.pcap", PCAP_HEADER, headers={"origin": "https://invalid.example"}
        ).status_code
        == 403
    )
    assert (
        client.get("/api/health", headers={"host": "external.example"}).status_code
        == 400
    )
    assert client.get("/api/health").json()["captures"] == 0


def test_multipart_cap_limits_declared_and_actual_size(client, monkeypatch):
    from app.routers import captures

    monkeypatch.setattr(captures, "MAX_REQUEST_BYTES", 1024)
    response = upload(client, "x.pcap", PCAP_HEADER, headers={"Content-Length": "2048"})
    assert response.status_code == 413
    response = upload(
        client, "x.pcap", PCAP_HEADER + bytes(2048), headers={"Content-Length": "1"}
    )
    assert response.status_code == 413
    assert client.get("/api/health").json()["captures"] == 0


def test_incomplete_multipart_and_extra_parts_never_reach_analysis(client, monkeypatch):
    from app import service

    def unexpected_decode(*args):
        pytest.fail("malformed multipart reached decoder")

    monkeypatch.setattr(service, "analyze", unexpected_decode)
    headers = {"Content-Type": "multipart/form-data; boundary=unit"}
    part = b'--unit\r\nContent-Disposition: form-data; name="file"; filename="a.pcap"\r\n\r\n'
    route = "/api/captures/upload"
    for data in (part + PCAP_HEADER, part + PCAP_HEADER + b"\r\n--unit\r\n"):
        assert client.post(route, headers=headers, content=data).status_code == 400
    monkeypatch.setattr(service, "MAX_BYTES", 4)
    assert upload(client, "x.pcap", PCAP_HEADER).status_code == 413


def test_empty_pcapng_and_truncated_record(client, tmp_path):
    response = upload(client, "../../capture.PCAPNG", NG_HEADER + NG_INTERFACE)
    assert response.status_code == 201
    capture_id = response.json()["capture_id"]
    prefix = f"/api/captures/{capture_id}"
    assert client.get(prefix + "/packets").json() == {"total": 0, "items": []}
    assert client.get(prefix + "/findings").json() == {"items": []}
    assert client.get(prefix + "/topology").json() == {"nodes": [], "edges": []}
    assert client.get(prefix + "/packets/1").status_code == 404
    assert client.get(prefix + "/streams/unknown").status_code == 404
    truncated = PCAP_HEADER + struct.pack("<IIII", 1, 0, 500, 500) + b"unfinished"
    short = upload(client, "cut.pcap", truncated)
    assert short.status_code == 201
    assert short.json()["warning_count"] >= 1 and short.json()["packet_count"] == 0
    first, second = client.get("/api/captures").json()["items"]
    assert first["filename"] == "capture.PCAPNG" and first["file_format"] == "pcapng"
    assert second["warnings"] and not second["is_seed"]
    assert not list(tmp_path.rglob("*.pcap*"))


def test_file_and_record_limits(client, tmp_path):
    from app.service import CaptureError, analyze

    with pytest.raises(CaptureError) as exc:
        analyze("oversize.pcap", bytes(20 * 1024 * 1024 + 1))
    assert exc.value.status == 413
    packet = struct.pack("<IIII", 10, 0, 14, 14) + bytes(14)
    response = upload(client, "excess.pcap", PCAP_HEADER + packet * 50_001)
    assert response.status_code == 413
    assert client.get("/api/health").json()["captures"] == 0
    assert not list(tmp_path.rglob("*.pcap"))


def test_warning_preview_is_bounded_at_the_record_limit(client):
    # Zero-length packet records are counted and skipped individually.
    response = upload(client, "warnings.pcap", PCAP_HEADER + bytes(16) * 50_000)
    assert response.status_code == 201
    assert response.json()["warning_count"] == 50_000
    item = client.get("/api/captures").json()["items"][0]
    assert item["packet_count"] == 0 and item["warning_count"] == 50_000
    assert 0 < len(item["warnings"]) <= 101


def test_pcapng_keeps_frame_numbers_when_one_frame_is_corrupt(client):
    from app.seed_pcap_generator import sample_tcp

    def epb(frame, timestamp):
        payload = frame + b"\0" * (-len(frame) % 4)
        length = len(payload) + 32
        return (
            struct.pack("<IIIIIII", 6, length, 0, 0, timestamp, len(frame), len(frame))
            + payload
            + struct.pack("<I", length)
        )

    malformed = bytearray(sample_tcp(b"synthetic-corrupt-tail"))
    malformed[14] = 0x44
    valid = sample_tcp(b"GET / HTTP/1.1\r\nHost: test.example\r\n\r\n")
    body = NG_HEADER + NG_INTERFACE + epb(malformed, 100) + epb(valid, 1_500_000)
    result = upload(client, "two.pcapng", body)
    assert result.status_code == 201
    assert result.json()["packet_count"] == result.json()["warning_count"] == 1
    assert client.get("/api/captures/1/packets/1").status_code == 404
    detail = client.get("/api/captures/1/packets/2").json()
    assert detail["packet"]["timestamp_sec"] == 1.5
    assert detail["layers"]["http"]["method"] == "GET"
    assert "synthetic-corrupt-tail" not in client.get("/api/captures").text


def test_spooling_never_touches_disk(client, monkeypatch):
    from tempfile import SpooledTemporaryFile

    def unexpected_rollover(self):
        pytest.fail("raw upload was spooled to disk")

    monkeypatch.setattr(SpooledTemporaryFile, "rollover", unexpected_rollover)
    response = upload(client, "test.pcap", b"?" * (1024 * 1024 + 1))
    assert response.status_code == 400


def test_streaming_exact_file_limit_without_content_length(monkeypatch):
    from tempfile import SpooledTemporaryFile

    from starlette.requests import Request

    from app.routers.captures import _receive_file
    from app.service import MAX_BYTES, CaptureError

    def unexpected_rollover(self):
        pytest.fail("raw upload was spooled to disk")

    monkeypatch.setattr(SpooledTemporaryFile, "rollover", unexpected_rollover)

    async def receive_upload(length):
        part = b'--unit\r\nContent-Disposition: form-data; name="file"; filename="x.pcap"\r\n\r\n'
        header = b"multipart/form-data; boundary=unit"
        scope = {"type": "http", "headers": [(b"content-type", header)]}

        def chunks():
            yield part
            for i in range(0, length, 65536):
                yield bytes(min(65536, length - i))
            yield b"\r\n--unit--\r\n"

        data = iter(chunks())

        async def receive():
            body = next(data, b"")
            return {"type": "http.request", "body": body, "more_body": bool(body)}

        name, value = await _receive_file(Request(scope, receive))
        return name, len(value)

    assert asyncio.run(receive_upload(MAX_BYTES)) == ("x.pcap", MAX_BYTES)
    with pytest.raises(CaptureError) as error:
        asyncio.run(receive_upload(MAX_BYTES + 1))
    assert error.value.status == 413


def test_concurrent_uploads_have_distinct_ids_and_complete_rows(client):
    from app.database import connection

    with ThreadPoolExecutor(max_workers=3) as pool:
        responses = list(
            pool.map(lambda _: upload(client, "empty.pcap", PCAP_HEADER), range(6))
        )
    assert all(r.status_code == 201 for r in responses)
    assert len({r.json()["capture_id"] for r in responses}) == 6
    with connection() as db:
        assert db.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
        assert db.execute("SELECT count(*) FROM captures").fetchone()[0] == 6


def test_filter_validation_and_bad_queries(client):
    valid = client.get(
        "/api/filters/validate", params={"filter": "tcp and port == 443"}
    )
    assert valid.json() == {"valid": True}
    assert upload(client, "sample.pcap", PCAP_HEADER).status_code == 201
    for expression in (
        "tcp and )",
        "a" * 513,
        "tcp && udp",
        "(" * 17 + "tcp" + ")" * 17,
    ):
        errors = []
        for path in ("filters/validate", "captures/1/packets", "captures/1/topology"):
            response = client.get("/api/" + path, params={"filter": expression})
            assert response.status_code == 400
            errors.append(response.json()["error"])
        assert errors[0] == errors[1] == errors[2]
        assert errors[0]["code"] == "INVALID_FILTER" and errors[0]["position"] >= 0


def test_three_captures_and_dashboard_totals(client, tmp_path):
    from app.service import seed

    seeds = seed()
    assert [capture["id"] for capture in seeds] == [1, 2, 3]
    assert [capture["packet_count"] for capture in seeds] == [220, 160, 190]
    assert seed() == seeds
    assert client.get("/api/health").json() == {"status": "ok", "captures": 3}
    assert client.get("/api/captures").json()["items"] == seeds
    assert len(list((tmp_path / "fixtures").glob("*.pcap"))) == 3
    seen = set()
    for capture in seeds:
        assert capture["is_seed"] and not capture["warning_count"]
        prefix = f"/api/captures/{capture['id']}"
        alerts = client.get(prefix + "/findings").json()["items"]
        assert len(alerts) == capture["finding_count"] == 2
        assert all(isinstance(a["metrics"], dict) and a["metrics"] for a in alerts)
        seen.update(a["detector_id"] for a in alerts)
        graph = client.get(prefix + "/topology").json()
        assert any(edge["flagged"] for edge in graph["edges"])
        assert any(node["alertCount"] for node in graph["nodes"])
        assert sum(node["bytesIn"] for node in graph["nodes"]) == capture["total_bytes"]
        assert (
            sum(node["bytesOut"] for node in graph["nodes"]) == capture["total_bytes"]
        )
        assert sum(edge["bytes"] for edge in graph["edges"]) == capture["total_bytes"]
        assert (
            sum(edge["packets"] for edge in graph["edges"]) == capture["packet_count"]
        )
        ips = {node["ip"] for node in graph["nodes"]}
        assert all({edge["source"], edge["target"]} <= ips for edge in graph["edges"])
    assert seen == {
        "DET_BEACON",
        "DET_DNS_TUNNEL",
        "DET_CLEARTEXT",
        "DET_PORTSCAN",
        "DET_ARP_CONFLICT",
        "DET_EXFIL",
    }


def test_filtered_page_graph_and_packet_detail(client):
    from app.service import seed

    seed()
    prefix = "/api/captures/1"
    expression = "tcp and port == 443"
    response = client.get(prefix + "/packets", params={"filter": expression})
    assert response.status_code == 200
    page = response.json()
    assert len(page["items"]) == page["total"] == 48
    sliced = client.get(
        prefix + "/packets", params={"filter": expression, "offset": 3, "limit": 2}
    ).json()
    assert sliced == {"total": 48, "items": page["items"][3:5]}
    assert client.get(prefix + "/packets?offset=300").json() == {
        "total": 220,
        "items": [],
    }
    summary = page["items"][0]
    assert "raw_hex" not in summary and "app_meta_json" not in summary
    frame = client.get(prefix + "/packets/" + str(summary["frame_no"])).json()
    assert frame["packet"] == summary
    assert frame["layers"]["tls"]["sni"].endswith(".example")
    assert len(bytes.fromhex(frame["raw_hex"])) == summary["length"]
    graph = client.get(prefix + "/topology", params={"filter": expression}).json()
    assert sum(edge["packets"] for edge in graph["edges"]) == 48
    assert all(edge["protocol"] == "TLS" for edge in graph["edges"])


def test_graph_flags_only_visible_directed_protocol_pairs():
    from app.service import _graph

    src, dst = "192.0.2.2", "192.0.2.1"
    dns = {"src_ip": src, "dst_ip": dst, "protocol": "DNS", "length": 80}
    http = {**dns, "protocol": "HTTP"}
    other = {**dns, "dst_ip": "192.0.2.3"}
    alerts = [
        {"src_ip": src, "dst_ip": dst, "detector_id": "DET_DNS_TUNNEL", "metrics": {}}
    ]
    graph = _graph([dns, http], alerts)
    assert [node["ip"] for node in graph["nodes"]] == [src, dst]
    assert [edge["flagged"] for edge in graph["edges"]] == [True, False]
    assert all(node["alertCount"] == 1 for node in graph["nodes"])
    assert all(node["alertCount"] == 0 for node in _graph([other], alerts)["nodes"])
    # A single multi-target finding counts once for its source.
    alerts[0]["metrics"]["dst_ips"] = [dst, other["dst_ip"]]
    multi = _graph([dns, other], alerts)
    assert len(multi["nodes"]) == 3 and all(
        node["alertCount"] == 1 for node in multi["nodes"]
    )
    assert all(edge["flagged"] for edge in multi["edges"])


def test_force_seed_preserves_upload_with_the_same_name(client, tmp_path):
    from app.service import CaptureError, seed

    seeds = seed()
    name = seeds[0]["filename"]
    uploaded = upload(client, name, PCAP_HEADER).json()
    assert uploaded["capture_id"] == 4
    assert [row["id"] for row in seed(force=True)] == [1, 2, 3]
    library = client.get("/api/captures").json()["items"]
    assert len(library) == 4 and not library[-1]["is_seed"]
    assert library[-1]["packet_count"] == 0
    # A pre-existing file isn't replaced just because its name matches.
    conflict = tmp_path / "fixtures" / name
    conflict.write_bytes(b"user-owned test data")
    with pytest.raises(CaptureError, match="보존"):
        seed(force=True)
    assert conflict.read_bytes() == b"user-owned test data"
    assert client.get("/api/captures").json()["items"] == library


def test_rollback_on_failed_packet_insert(client):
    from app.database import connection
    from app.pcap_codec import write_pcap
    from app.seed_pcap_generator import sample_tcp
    from app.service import analyze

    with connection(write=True) as db:
        db.execute("""CREATE TRIGGER reject_second BEFORE INSERT ON packets WHEN NEW.frame_no=2
                      BEGIN SELECT RAISE(ABORT,'synthetic failure'); END""")
    with pytest.raises(sqlite3.IntegrityError, match="synthetic failure"):
        analyze(
            "rollback.pcap", write_pcap([(1, sample_tcp(b"")), (2, sample_tcp(b""))])
        )
    assert client.get("/api/health").json()["captures"] == 0
    with connection() as db:
        assert db.execute("SELECT COUNT(*) FROM packets").fetchone()[0] == 0


def test_split_credentials_are_masked_before_sqlite_filter_export_and_follow(
    client, tmp_path
):
    from app.database import connection
    from app.pcap_codec import write_pcap
    from app.seed_pcap_generator import sample_tcp
    from app.service import export_capture

    private_values = [
        b"sample-query-value",
        b"first-auth-part",
        b"second-auth-part",
        b"demo-cookie-value",
        b"synthetic-body-value",
        b"reply-only-value",
    ]
    head = (
        b"POST /check?token="
        + private_values[0]
        + b" HTTP/1.1\r\nHost: unit.example\r\nAuthoriz"
    )
    middle = b"ation: Basic " + private_values[1]
    tail = (
        private_values[2]
        + b"\r\nCookie: sid="
        + private_values[3]
        + b"\r\n\r\npassword="
        + private_values[4]
    )
    reply = b"HTTP/1.1 200 OK\r\nSet-Cookie: session=" + private_values[5] + b"\r\n\r\n"
    frames = [
        sample_tcp(head),
        sample_tcp(tail, seq=100 + len(head) + len(middle)),
        sample_tcp(middle, seq=100 + len(head)),
        sample_tcp(tail, seq=100 + len(head) + len(middle)),
        sample_tcp(reply, reverse=True),
    ]
    result = upload(client, "mask.pcap", write_pcap(list(enumerate(frames, 1))))
    assert result.status_code == 201 and result.json()["finding_count"] >= 1
    prefix = "/api/captures/1"
    page = client.get(prefix + "/packets").json()
    key = page["items"][0]["stream_key"]
    stream = client.get(prefix + "/streams/" + key).json()
    assert {item["direction"] for item in stream["segments"]} == {"C2S", "S2C"}
    assert any("unit.example" in item["text"] for item in stream["segments"])
    details = [
        client.get(prefix + "/packets/" + str(row["frame_no"])).json()
        for row in page["items"]
    ]
    assert [len(bytes.fromhex(item["raw_hex"])) for item in details] == [
        len(frame) for frame in frames
    ]
    report = export_capture(1)
    assert "DET_CLEARTEXT" in {item["detector_id"] for item in report["findings"]}
    with connection() as db:
        dump = "\n".join(db.iterdump())
    values = [json.dumps((stream, report, details, page)).encode(), dump.encode()]
    values.extend(file.read_bytes() for file in tmp_path.glob("pulse.db*"))
    for private in private_values:
        assert not any(
            private in data or private.hex().encode() in data.lower() for data in values
        )
        filtered = client.get(
            prefix + "/packets", params={"filter": f'contains == "{private.decode()}"'}
        )
        assert filtered.json() == {"total": 0, "items": []}
    assert not list(tmp_path.rglob("*.pcap*"))
