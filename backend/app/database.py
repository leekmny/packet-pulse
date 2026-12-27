"""A separate SQLite snapshot per request, shared by the CLI and HTTP adapters."""

import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

DDL = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS captures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    filename TEXT NOT NULL,
    file_format TEXT NOT NULL CHECK (file_format IN ('pcap', 'pcapng')),
    packet_count INTEGER NOT NULL DEFAULT 0,
    total_bytes INTEGER NOT NULL DEFAULT 0,
    duration_sec REAL NOT NULL DEFAULT 0.0,
    finding_count INTEGER NOT NULL DEFAULT 0,
    warning_count INTEGER NOT NULL DEFAULT 0,
    warnings_json TEXT NOT NULL DEFAULT '[]',
    is_seed INTEGER NOT NULL DEFAULT 0 CHECK (is_seed IN (0,1)),
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS packets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    capture_id INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
    frame_no INTEGER NOT NULL,
    timestamp_sec REAL NOT NULL,
    length INTEGER NOT NULL,
    src_mac TEXT,
    dst_mac TEXT,
    src_ip TEXT,
    dst_ip TEXT,
    protocol TEXT NOT NULL,
    src_port INTEGER,
    dst_port INTEGER,
    tcp_flags TEXT,
    stream_key TEXT,
    info_summary TEXT NOT NULL,
    app_meta_json TEXT,
    raw_hex TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hunting_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    capture_id INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
    detector_id TEXT NOT NULL,
    category TEXT NOT NULL CHECK (category IN (
        'Network Reconnaissance & L2 Anomalies',
        'Covert Channels & Periodic Signaling',
        'Cleartext Exposure & Volume Exfiltration'
    )),
    severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    score REAL NOT NULL CHECK (score >= 0.0 AND score <= 1.0),
    src_ip TEXT,
    dst_ip TEXT,
    summary TEXT NOT NULL,
    metrics_json TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_seed_name ON captures(filename) WHERE is_seed=1;
CREATE UNIQUE INDEX IF NOT EXISTS idx_packets_capture_frame ON packets(capture_id, frame_no);
CREATE INDEX IF NOT EXISTS idx_packets_stream ON packets(capture_id, stream_key);
CREATE INDEX IF NOT EXISTS idx_findings_capture ON hunting_findings(capture_id, severity);
"""


def db_path() -> Path:
    return Path(
        os.getenv("PACKETPULSE_DB_PATH") or ROOT / "data" / "packetpulse.db"
    ).resolve()


def init_db():
    target = db_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(target, timeout=15)
    try:
        db.executescript(DDL)
    finally:
        db.close()


@contextmanager
def connection(*, write=False):
    db = sqlite3.connect(db_path(), timeout=15)
    db.row_factory = sqlite3.Row
    try:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        with db:
            yield db
    finally:
        db.close()
