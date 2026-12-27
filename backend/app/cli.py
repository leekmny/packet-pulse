"""Offline JSON tools for synthetic samples and operator-selected capture files."""

import argparse
import json
import os
import sqlite3
import stat
import sys
from pathlib import Path

from .bpf_filter import FilterError, parse_filter

MAX_BYTES = 20 * 1024 * 1024


def _number(value: str, low: int = 1, high: int = 2**63 - 1) -> int:
    n = int(value)
    if not low <= n <= high:
        raise argparse.ArgumentTypeError(f"expected {low}..{high}")
    return n


def _local(path: Path) -> Path:
    if str(path).replace("\\", "/").startswith("//"):
        raise ValueError("Choose a local path")
    return path.absolute()


def _read(path: Path) -> bytes:
    source = _local(path)
    meta = source.lstat()
    if (
        source.suffix.lower() not in {".pcap", ".pcapng"}
        or not stat.S_ISREG(meta.st_mode)
        or getattr(meta, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        or meta.st_size > MAX_BYTES
    ):
        raise ValueError("Choose a regular capture file up to 20 MiB")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    with os.fdopen(os.open(source, flags), "rb") as f:
        if not os.path.samestat(meta, os.fstat(f.fileno())):
            raise ValueError("The selected file changed")
        data = f.read(MAX_BYTES + 1)
    if not data or len(data) > MAX_BYTES:
        raise ValueError("Invalid capture size")
    return data


def _json(report):
    return (
        json.dumps(report, ensure_ascii=False, allow_nan=False, indent=2) + "\n"
    ).encode("utf-8")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="packet-pulse", allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    seed = commands.add_parser("seed", help="load three offline capture fixtures")
    seed.add_argument(
        "--force", action="store_true", help="refresh synthetic records only"
    )
    analyze = commands.add_parser("analyze", help="analyze a local PCAP or PCAPNG file")
    analyze.add_argument("file", type=Path)
    packets = commands.add_parser("packets", help="print a page of packet summaries")
    packets.add_argument("capture_id", type=_number)
    packets.add_argument("--filter", default="")
    packets.add_argument(
        "--limit", type=lambda value: _number(value, 1, 1000), default=200
    )
    packets.add_argument("--offset", type=lambda value: _number(value, 0), default=0)
    export = commands.add_parser("export", help="export analysis results as UTF-8 JSON")
    export.add_argument("capture_id", type=_number)
    export.add_argument("--out", type=Path, help="a new JSON file, default stdout")
    args = parser.parse_args(argv)

    from . import database, service

    try:
        if args.command == "packets":
            parse_filter(args.filter)
        if args.command == "analyze":
            data = _read(args.file)
        database.init_db()
        if args.command == "seed":
            report = {"items": service.seed(force=args.force)}
        elif args.command == "analyze":
            report = service.analyze(args.file.name, data)
        elif args.command == "packets":
            report = service.packets(
                args.capture_id, args.filter, args.limit, args.offset
            )
        else:
            report = service.export_capture(args.capture_id)
            if args.out:
                path = _local(args.out)
                if path.suffix.lower() != ".json" or ":" in path.name:
                    raise ValueError("Output must be a JSON file")
                encoded = _json(report)
                # Exclusive create and owner-only permissions where supported.
                with os.fdopen(
                    os.open(
                        path,
                        os.O_CREAT
                        | os.O_WRONLY
                        | os.O_EXCL
                        | getattr(os, "O_BINARY", 0),
                        0o600,
                    ),
                    "wb",
                ) as out:
                    out.write(encoded)
                report = {"capture_id": args.capture_id, "bytes_written": len(encoded)}
        sys.stdout.buffer.write(_json(report))
        return 0
    except FilterError as err:
        parser.error(f"Filter at {err.position}: {err.message}")
    except service.CaptureError as err:
        parser.error(f"{err.code}: {err.message}")
    except (ValueError, OSError, sqlite3.Error):
        parser.error(
            "Check file type, size (20 MiB), permissions and storage. Use a new .json output path."
        )


if __name__ == "__main__":
    raise SystemExit(main())
