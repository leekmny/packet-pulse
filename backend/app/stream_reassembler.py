"""Sequence-aware bidirectional reassembly with bounded memory even across large gaps."""

import json
from collections import defaultdict

SERVER_PORTS = {21, 23, 53, 80, 443, 8080, 8443}


def _classify(packets):
    groups = defaultdict(list)
    sessions = {}
    number = 0
    for p in packets:
        tcp = p["_meta"].get("tcp")
        if tcp is None:
            continue
        src = p["src_ip"], p["src_port"]
        dst = p["dst_ip"], p["dst_port"]
        pair = tuple(sorted((src, dst)))  # protocol is TCP for this entire partition
        flags = tcp["flags"].split(",")
        opening = "SYN" in flags and "ACK" not in flags
        state = sessions.get(pair)
        if not state or (
            opening and (state["initial"] != tcp["seq"] or state["closed"])
        ):
            number += 1
            from_server = ("SYN" in flags and "ACK" in flags) or (
                not opening and src[1] in SERVER_PORTS and dst[1] not in SERVER_PORTS
            )
            state = sessions[pair] = {
                "client": dst if from_server else src,
                "key": f"tcp-{number:06}",
                "initial": tcp["seq"] if opening else None,
                "closed": False,
            }
        if "RST" in flags or "FIN" in flags:
            state["closed"] = True
        tcp["direction"] = "C2S" if src == state["client"] else "S2C"
        p["stream_key"] = state["key"]
        if tcp["payload_length"]:
            groups[(state["key"], tcp["direction"])].append(p)
    return groups


def _runs(rows):
    """Yield contiguous byte islands and source spans. Never allocate a hole."""
    records = []
    base = None
    for p in rows:
        tcp = p["_meta"]["tcp"]
        seq = tcp["seq"] + int("SYN" in tcp["flags"])
        if base is None:
            base = seq
        relative = ((seq - base + 2**31) & 0xFFFFFFFF) - 2**31
        records.append((relative, p["frame_no"], p))
    body = bytearray()
    positions = []
    start = None
    for sequence, _, packet in sorted(records, key=lambda entry: entry[:2]):
        layer = packet["_meta"]["tcp"]
        off, size = layer["payload_offset"], layer["payload_length"]
        payload = packet["_raw"][off : off + size]
        if start is None or sequence > start + len(body):
            if positions:
                yield bytes(body), positions
            start, body, positions = sequence, bytearray(), []
        pos = sequence - start
        overlap = len(body) - pos
        body.extend(payload[overlap:])
        positions.append((packet, pos, off, size))
    if positions:
        yield bytes(body), positions


def redact_streams(packets, inspect):
    """Map one sanitized canonical direction back to *all* copies, including retransmissions."""
    for rows in _classify(packets).values():
        for data, positions in _runs(rows):
            first = positions[0][0]
            safe, proto, info, details = inspect(
                data, {first["src_port"], first["dst_port"]}
            )
            if len(safe) != len(data):
                raise ValueError("마스킹 길이가 일치하지 않습니다.")
            first["_meta"].update(details)
            for packet, offset, header_size, length in positions:
                frame = packet["_raw"]
                packet["_raw"] = (
                    frame[:header_size]
                    + safe[offset : offset + length]
                    + frame[header_size + length :]
                )
                if proto:
                    packet["protocol"] = proto
                    packet["info_summary"] = (
                        info if packet is first else f"{proto} · 연결 세그먼트"
                    )


def follow_stream(packets):
    """The persistence layer provides only sanitized frames."""
    groups = defaultdict(list)
    for source in packets:
        metadata = json.loads(source["app_meta_json"])
        tcp = metadata.get("tcp")
        if tcp and tcp["payload_length"]:
            group = source["stream_key"], tcp["direction"]
            groups[group].append(
                {
                    "frame_no": source["frame_no"],
                    "_meta": metadata,
                    "_raw": bytes.fromhex(source["raw_hex"]),
                }
            )
    result = []
    for (_, direction), rows in groups.items():
        for body, positions in _runs(rows):
            segment = {
                "direction": direction,
                "text": body.decode("utf-8", errors="replace"),
                "hex": body.hex(),
            }
            result.append((min(p["frame_no"] for p, *_ in positions), segment))
    return [s for _, s in sorted(result, key=lambda entry: entry[0])]
