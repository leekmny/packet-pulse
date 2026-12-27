"""Offline aggregate detectors. All inputs have already passed stream redaction."""

import itertools
import json
import math
from collections import Counter, defaultdict, deque
from statistics import fmean, median, pstdev

SIGNALING = "Covert Channels & Periodic Signaling"
VOLUME = "Cleartext Exposure & Volume Exfiltration"
NETWORK = "Network Reconnaissance & L2 Anomalies"


def _clamp(x):
    return max(0.0, min(1.0, x))


def shannon_entropy(text):
    if not text:
        return 0.0
    return -sum(
        (n / len(text)) * math.log2(n / len(text)) for n in Counter(text).values()
    )


def beacon_metrics(timestamps, lengths):
    times = sorted(timestamps)
    gaps = [after - before for before, after in itertools.pairwise(times)]
    if not gaps or len(times) != len(lengths):
        raise ValueError("두 연결 이상의 시각과 길이를 짝지어 입력하세요.")
    center = median(gaps)
    mad = median(abs(gap - center) for gap in gaps)
    mean_time = fmean(gaps)
    cv_t = pstdev(gaps) / mean_time if mean_time else 0.0
    cv_l = pstdev(lengths) / max(1, fmean(lengths))
    regularity = _clamp(1 - mad / max(0.1, center))
    size = _clamp(1 - cv_l)
    frequency = _clamp(len(times) / 20)
    return {
        "connections": len(times),
        "median": center,
        "mad": mad,
        "cv_t": cv_t,
        "cv_l": cv_l,
        "score": 0.5 * regularity + 0.3 * size + 0.2 * frequency,
    }


def dns_metrics(queries):
    subdomains, widths = [], []
    special = 0
    for name, qtype in queries:
        labels = name.lower().rstrip(".").split(".")[:-2]
        subdomains.append("".join(labels))
        widths.extend(map(len, labels))
        special += qtype in (10, 16)
    count = len(subdomains)
    entropy = fmean(map(shannon_entropy, subdomains)) if count else 0
    width = max(widths, default=0)
    unique = len(set(subdomains)) / max(1, count)
    txt = special / max(1, count)
    score = (
        0.35 * _clamp((entropy - 2.5) / 2)
        + 0.25 * _clamp(width / 40)
        + 0.25 * unique
        + 0.15 * txt
    )
    return {
        "queries": count,
        "avg_entropy": entropy,
        "max_label": width,
        "unique_ratio": unique,
        "txt_ratio": txt,
        "score": score,
    }


def _finding(kind, category, src, dst, summary, metrics, severity="HIGH"):
    return {
        "detector_id": kind,
        "category": category,
        "severity": severity,
        "score": _clamp(metrics["score"]),
        "src_ip": src,
        "dst_ip": dst,
        "summary": summary,
        "metrics_json": json.dumps(metrics, ensure_ascii=False),
    }


def _scan_windows(packets):
    """Match one reverse ACK per SYN. Score each full 60-second window after its replies."""
    pending = defaultdict(deque)
    probes = defaultdict(list)
    for row in packets:
        flags = (row.get("tcp_flags") or "").split(",")
        if "SYN" not in flags and "ACK" not in flags:
            continue
        src, dst = row["src_ip"], row["dst_ip"]
        client, server = row["src_port"], row["dst_port"]
        t = row["timestamp_sec"]
        if flags == ["SYN"]:
            event = [t, server, dst, None]
            probes[src].append(event)
            pending[(src, client, dst, server)].append(event)
        elif "ACK" in flags:
            queue = pending.get((dst, server, src, client))
            if queue:
                while queue and queue[0][0] < t - 60:
                    queue.popleft()
                if queue:
                    queue.popleft()[3] = t

    for src, events in probes.items():
        if len(events) < 10:
            continue
        # Reply times can be out of order relative to the original SYNs.
        responses = sorted((e[3], i) for i, e in enumerate(events) if e[3] is not None)
        by_port = defaultdict(Counter)
        right = response = acks = horizontal = 0
        for left, (start, port, dst, reply) in enumerate(events):
            end = start + 60
            while right < len(events) and events[right][0] <= end:
                _, target_port, host, _ = events[right]
                hosts = by_port[target_port]
                hosts[host] += 1
                if hosts[host] == 1 and len(hosts) == 10:
                    horizontal += 1
                right += 1
            while response < len(responses) and responses[response][0] <= end:
                acks += responses[response][1] >= left
                response += 1
            count = right - left
            ratio = count / max(1, acks)
            if ratio >= 3 and (len(by_port) >= 15 or horizontal):
                targets = sorted({e[2] for e in events[left:right]})
                most = max(map(len, by_port.values()))
                metrics = {
                    "syn": count,
                    "ack": acks,
                    "unique_ports": len(by_port),
                    "unique_hosts": len(targets),
                    "max_hosts_per_port": most,
                    "ratio": ratio,
                    "window_sec": 60,
                    "dst_ips": targets,
                    "score": _clamp(count / (count + acks)),
                }
                yield _finding(
                    "DET_PORTSCAN",
                    NETWORK,
                    src,
                    dst,
                    f"60초 동안 SYN {count}건, 응답 ACK {acks}건",
                    metrics,
                )
                break
            if reply is not None and reply <= end:
                acks -= 1
            hosts = by_port[port]
            hosts[dst] -= 1
            if not hosts[dst]:
                horizontal -= len(hosts) == 10
                del hosts[dst]
            if not hosts:
                del by_port[port]


def _internal(ip):
    return ip.startswith(("10.", "192.168."))


def hunt(packets):
    ordered = sorted(packets, key=lambda p: p["timestamp_sec"])
    findings = []
    flows = defaultdict(dict)
    questions = defaultdict(list)
    clear = Counter()
    macs, targets = defaultdict(set), defaultdict(dict)
    totals = defaultdict(lambda: [0, 0])
    for number, packet in enumerate(ordered):
        src, dst = packet["src_ip"], packet["dst_ip"]
        if not src or not dst:
            continue
        meta = json.loads(packet.get("app_meta_json") or "{}")
        arp = meta.get("arp")
        if arp and arp["operation"] == 2:
            sender = arp.get("sender_ip", src)
            macs[sender].add(arp["sender_mac"])
            targets[sender][dst] = None
        if arp:
            continue
        if _internal(src) != _internal(dst):
            if _internal(src):
                totals[(src, dst)][0] += packet["length"]
            else:
                totals[(dst, src)][1] += packet["length"]
        if meta.get("cleartext"):
            clear[(src, dst)] += 1
        dns = meta.get("dns")
        if dns and not dns["qr"]:
            suffix = ".".join(dns["qname"].lower().split(".")[-2:])
            questions[(src, dst, suffix)].append((dns["qname"], dns["qtype"]))
        # Reassembled TCP connections count once. DNS queries are measured separately.
        tcp, udp = meta.get("tcp"), meta.get("udp")
        if (
            packet["protocol"] != "DNS"
            and (tcp or udp)
            and (not tcp or tcp.get("direction") != "S2C")
        ):
            grouped = flows[(src, dst, packet["dst_port"])]
            entry = grouped.setdefault(
                packet.get("stream_key") or number, [packet["timestamp_sec"], 0]
            )
            entry[1] += (tcp or udp)["payload_length"]

    for (src, dst, port), entries in flows.items():
        if len(entries) >= 6:
            timestamps, lengths = zip(*entries.values())
            m = beacon_metrics(timestamps, lengths)
            if m["score"] >= 0.72:
                m["dst_port"] = port
                findings.append(
                    _finding(
                        "DET_BEACON",
                        SIGNALING,
                        src,
                        dst,
                        f"{port}번 포트 연결 {len(entries)}회 · 간격 중앙값 {m['median']:.2f}초",
                        m,
                    )
                )
    for (src, dst, suffix), queries in questions.items():
        m = dns_metrics(queries)
        if (
            m["avg_entropy"] >= 3.6
            and m["max_label"] >= 28
            and m["unique_ratio"] >= 0.70
            and m["txt_ratio"] >= 0.30
            and m["score"] >= 0.65
        ):
            m["domain"] = suffix
            findings.append(
                _finding(
                    "DET_DNS_TUNNEL",
                    SIGNALING,
                    src,
                    dst,
                    f"{suffix} 질의 {len(queries)}건 · 평균 엔트로피 {m['avg_entropy']:.2f}",
                    m,
                )
            )
    findings.extend(_scan_windows(ordered))
    for (src, dst), count in clear.items():
        findings.append(
            _finding(
                "DET_CLEARTEXT",
                VOLUME,
                src,
                dst,
                f"평문 인증 정보 의심 구간 {count}건 · 값 가림",
                {"occurrences": count, "masked": True, "score": 1.0},
            )
        )
    for sender, addresses in macs.items():
        if len(addresses) >= 2:
            m = {
                "sender_macs": sorted(addresses),
                "dst_ips": list(targets[sender]),
                "score": 0.95,
            }
            findings.append(
                _finding(
                    "DET_ARP_CONFLICT",
                    NETWORK,
                    sender,
                    m["dst_ips"][0],
                    f"동일 IP에서 서로 다른 MAC 주소 {len(addresses)}개 응답",
                    m,
                    "CRITICAL",
                )
            )
    for (src, dst), (outgoing, incoming) in totals.items():
        ratio = outgoing / max(1, outgoing + incoming)
        if outgoing >= 65536 and ratio >= 0.85:
            m = {
                "bytes_out": outgoing,
                "bytes_in": incoming,
                "ratio": ratio,
                "score": ratio,
            }
            findings.append(
                _finding(
                    "DET_EXFIL",
                    VOLUME,
                    src,
                    dst,
                    f"외부 송신 {outgoing:,} B · 송신 비율 {ratio:.1%}",
                    m,
                )
            )
    return findings
