import json
import os
import subprocess
import sys

import pytest


@pytest.fixture
def cli(tmp_path):
    root = tmp_path / "samples"
    db = tmp_path / "inspector.db"

    def invoke(*args, error=False):
        cmd = [sys.executable, "-m", "app.cli", *map(str, args)]
        proc = subprocess.run(
            cmd,
            check=False,
            env=dict(
                os.environ,
                PACKETPULSE_DB_PATH=str(db),
                PACKETPULSE_CAPTURE_DIR=str(root),
            ),
            timeout=30,
            capture_output=True,
        )
        if error:
            assert (
                proc.returncode == 2
                and not proc.stdout
                and b"Traceback" not in proc.stderr
            )
            return
        assert proc.returncode == 0, proc.stderr.decode(errors="replace")
        return json.loads(proc.stdout)

    return invoke, root


def test_full_workflow(cli, tmp_path):
    run, root = cli
    first = run("seed")
    assert len(first["items"]) == 3
    assert [r["id"] for r in run("seed")["items"]] == [1, 2, 3]
    capture = root / "capture_01_beacon_dns.pcap"
    imported = run("analyze", capture)
    assert (
        imported["capture_id"] == 4
        and imported["packet_count"] == first["items"][0]["packet_count"]
    )
    assert len(run("seed", "--force")["items"]) == 3
    rows = run("packets", 4, "--filter", "tcp and port == 443", "--limit", 3)
    assert rows["total"] >= 3 and len(rows["items"]) == 3
    assert all(443 in [row["src_port"], row["dst_port"]] for row in rows["items"])
    data = run("export", 4)
    assert set(data) >= {"capture", "packets", "findings", "topology"}
    assert len(data["packets"]) == imported["packet_count"]
    dest = tmp_path / "점검 결과.json"
    run("export", 4, "--out", dest)
    assert json.loads(dest.read_text(encoding="utf-8")) == data
    run("export", 4, "--out", dest, error=True)
    assert json.loads(dest.read_text(encoding="utf-8")) == data


def test_cli_rejects_invalid_inputs(cli, tmp_path):
    run, _ = cli
    bad = tmp_path / "broken.pcap"
    bad.write_bytes(b"broken")
    run("analyze", bad, error=True)
    run("analyze", tmp_path, error=True)
    run("analyze", tmp_path / "absent.pcapng", error=True)
    run("export", 0, error=True)
    run("export", 2**63, error=True)
    run("export", 42, error=True)
    run("packets", 1, "--filter", "tcp or (", error=True)
    run("packets", 1, "--limit", 0, error=True)
    with bad.open("wb") as out:
        out.truncate(20 * 1024 * 1024 + 1)
    run("analyze", bad, error=True)
