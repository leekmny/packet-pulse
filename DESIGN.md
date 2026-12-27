# 05. Packet Pulse 설계서 (`packet-pulse`)

외부 드라이버(Npcap/WinPcap) 없이 PCAP 및 PCAPNG 파일을 순수 파이썬으로 파싱해 TCP 세션 재조립, TLS 메타 추출, 통계 기반 네트워크 이상 탐지, Force-Directed 토폴로지 시각화를 제공하는 패킷 헌팅 워크벤치 설계서다.

---

## Section 1. Domain Research & Standards

### 1.1 PCAP / PCAPNG 바이너리 프레임 규격
- **Classic libpcap**: 24바이트 글로벌 헤더(매직 `0xA1B2C3D4` LE / `0xD4C3B2A1` BE, 링크타입 `1=Ethernet`) + 패킷별 16바이트 레코드 헤더(`ts_sec`, `ts_usec`, `incl_len`, `orig_len`) + 원시 프레임 바이트.
- **PCAPNG (Block-based)**: Section Header Block(`0x0A0D0D0A`), Interface Description Block(`0x00000001`), Enhanced Packet Block(`0x00000006`)을 순수 파이썬 파서로 지원한다.
- **프로토콜 계층 디코딩**: Ethernet II(14B) -> ARP(0x0806) / IPv4(0x0800) -> TCP(6) / UDP(17) / ICMP(1) -> 애플리케이션 메타(DNS QNAME/QTYPE, HTTP 요청 헤더, TLS ClientHello SNI 및 cipher/extension 목록 해시).

### 1.2 상위 네트워크 위협 분류 (3대 상위 범주)
6개 통계 이상 탐지기는 아래 3개 상위 범주로 매핑한다.
1. **Network Reconnaissance & L2 Anomalies**: 포트 스캔 비대칭 및 ARP MAC-IP 매핑 충돌.
2. **Covert Channels & Periodic Signaling**: 고정 주기 아웃바운드 비콘 타이밍 이상 및 DNS 고엔트로피 서브도메인 터널링 이상.
3. **Cleartext Exposure & Volume Exfiltration**: 평문 HTTP 인증 헤더 노출 및 외부 송신 바이트 비대칭 급증.

---

## Section 2. System Architecture & Directory Tree

```mermaid
flowchart LR
    subgraph Input["PCAP / PCAPNG Files"]
        Upload["User Upload or 3 Synthetic Fixtures"]
    end

    subgraph Backend["FastAPI Packet Engine (:8106)"]
        Parser["Pure-Python PCAP/PCAPNG & Protocol Dissector"]
        TCP["TCP Stream Reassembler & TLS Meta Extractor"]
        Hunter["6 Statistical Anomaly Detectors"]
        BPF["BPF-Style Mini Filter AST Evaluator"]
        DB[("SQLite WAL: data/packetpulse.db")]
    end

    subgraph Frontend["React + Vite Workbench (:5105)"]
        Topo["Canvas Force-Directed Topology Graph"]
        PktList["Filterable Packet Table"]
        Hex["Hex + ASCII Inspector & TCP Stream Follow"]
        Alerts["Hunting Findings & Score Breakdown"]
    end

    Upload --> Parser --> TCP --> Hunter --> DB
    DB --> BPF --> PktList
    DB --> Topo & Hex & Alerts
```

### 디렉터리 구조

```text
packet-pulse/
├── DESIGN.md
├── README.md
├── LICENSE
├── AUDIT_REPORT.md
├── .gitignore
├── .gitattributes
├── .env.example
├── start.ps1
├── .github/workflows/ci.yml
├── data/
│   └── captures/                    # 3종 합성 PCAP 픽스처 저장
├── backend/
│   ├── requirements.txt
│   ├── app/
│   │   ├── main.py                  # FastAPI (:8106)
│   │   ├── database.py              # SQLite WAL 스키마
│   │   ├── models.py                # Pydantic v2 스키마
│   │   ├── pcap_codec.py            # 순수 파이썬 PCAP/PCAPNG 디코더 + PCAP 라이터
│   │   ├── dissector.py             # Eth/ARP/IPv4/TCP/UDP/DNS/HTTP/TLS ClientHello 파서
│   │   ├── stream_reassembler.py    # 5-tuple TCP 세션 재조립 및 방향별 페이로드 버퍼
│   │   ├── threat_hunters.py        # 6종 통계 이상 탐지 엔진
│   │   ├── bpf_filter.py            # 미니 BPF 필터 렉서/파서(AST)/평가기
│   │   ├── seed_pcap_generator.py   # 3종 혼합 테스트 PCAP 생성기
│   │   ├── cli.py                   # seed, analyze, export CLI
│   │   └── routers/
│   │       ├── captures.py
│   │       ├── packets.py
│   │       ├── streams.py
│   │       └── hunting.py
│   └── tests/
│       ├── test_pcap_codec.py
│       ├── test_dissector.py
│       ├── test_threat_hunters.py
│       ├── test_bpf_filter.py
│       └── test_api.py
└── frontend/
    ├── package.json
    ├── tsconfig.json
    ├── vite.config.ts
    └── src/
        ├── App.tsx
        ├── types/packet.ts
        ├── api/client.ts
        ├── components/
        │   ├── TopologyCanvas.tsx   # Force-Directed 물리 그래프
        │   ├── FilterBar.tsx        # BPF 미니 필터 입력 및 구문 검증
        │   ├── PacketTable.tsx
        │   ├── HexAsciiInspector.tsx
        │   ├── TcpFollowModal.tsx
        │   └── HuntingFindingsPanel.tsx
        └── __tests__/
            └── FilterBar.test.tsx
```

---

## Section 3. Data Models & Persistence Schema

### 3.1 SQLite DDL (`backend/app/database.py`)

```sql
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

CREATE INDEX IF NOT EXISTS idx_packets_capture_frame ON packets(capture_id, frame_no);
CREATE INDEX IF NOT EXISTS idx_packets_stream ON packets(capture_id, stream_key);
CREATE INDEX IF NOT EXISTS idx_findings_capture ON hunting_findings(capture_id, severity);
```

### 3.2 핵심 TypeScript 인터페이스 (`frontend/src/types/packet.ts`)

```typescript
export type HuntingCategory =
  | "Network Reconnaissance & L2 Anomalies"
  | "Covert Channels & Periodic Signaling"
  | "Cleartext Exposure & Volume Exfiltration";

export interface PacketRow {
  id: number;
  frame_no: number;
  timestamp_sec: number;
  length: number;
  src_ip: string | null;
  dst_ip: string | null;
  protocol: string;
  src_port: number | null;
  dst_port: number | null;
  tcp_flags: string | null;
  stream_key: string | null;
  info_summary: string;
}

export interface TopologyNode {
  id: string;
  ip: string;
  packets: number;
  bytesOut: number;
  bytesIn: number;
  alertCount: number;
}

export interface TopologyEdge {
  source: string;
  target: string;
  protocol: string;
  packets: number;
  bytes: number;
  flagged: boolean;
}
```

---

## Section 4. Core Algorithms, Math & Domain Rules

### 4.1 TLS ClientHello SNI & JA3 스타일 핑거프린트 추출 (`dissector.py`)
- TCP 페이로드가 TLS Handshake(`0x16`), Version(`0x0301..0x0303`), Handshake Type ClientHello(`0x01`)일 때 다음 필드를 추출한다.
  - `tls_version`, `cipher_suites[]`, `extensions[]`, `elliptic_curves[]`, `ec_point_formats[]`.
  - Extension Type `0x0000`(server_name)에서 호스트명(SNI)을 추출하고, 위 5개 필드를 GREASE 값 제거 후 쉼표/하이픈 연결 문자열의 MD5로 핑거프린트를 계산한다.

### 4.2 위협 헌팅 탐지 알고리즘 6종 수학 공식 (`threat_hunters.py`)

1. **주기적 비콘 타이밍 이상 (`DET_BEACON`, Covert Channels & Periodic Signaling)**:
   - 동일 `(src_ip, dst_ip, dst_port)` 연결 횟수 $N \ge 6$일 때 도착 간격 배열 $\Delta t_i = t_{i+1} - t_i$와 페이로드 크기 배열 $L_i$를 계산한다.
   - 중앙값 $m = \text{median}(\Delta t)$, 중앙절대편차 $\text{MAD} = \text{median}(|\Delta t_i - m|)$, 변동계수 $CV_t = \sigma_{\Delta t} / \mu_{\Delta t}$, 크기 변동계수 $CV_L = \sigma_L / \max(1, \mu_L)$.
   - 시간 규칙성 점수: $S_{time} = \max(0, 1 - (\text{MAD} / \max(0.1, m)))$
   - 크기 균일성 점수: $S_{size} = \max(0, 1 - CV_L)$
   - 빈도 가중치: $S_{freq} = \min(1.0, N / 20.0)$
   - 종합 점수: $\text{Score}_{beacon} = 0.50 \cdot S_{time} + 0.30 \cdot S_{size} + 0.20 \cdot S_{freq}$. 임계치 `>= 0.72` 시 `HIGH` 경보.

2. **DNS 터널링 및 DGA 엔트로피 이상 (`DET_DNS_TUNNEL`, Covert Channels & Periodic Signaling)**:
   - 질의 도메인에서 최상위 2개 라벨을 제외한 서브도메인 문자열 $X$의 Shannon Entropy를 산출한다.
   - $H(X) = -\sum_{c} p(c) \log_2 p(c)$
   - 위험 지표: 평균 엔트로피 $\bar{H} \ge 3.6$, 최대 라벨 길이 `>= 28`, 고유 서브도메인 비율 `unique_sub / total_queries >= 0.70`, TXT/NULL 레코드 비율 `>= 0.30`.
   - 종합 점수: `0.35 * clamp((H-2.5)/2.0) + 0.25 * clamp(max_label/40) + 0.25 * unique_ratio + 0.15 * txt_ratio`. `>= 0.65` 시 `HIGH` 경보.

3. **포트 스캔 이상 (`DET_PORTSCAN`, Network Reconnaissance & L2 Anomalies)**:
   - 60초 슬라이딩 윈도우에서 동일 `src_ip`의 TCP SYN 전용 패킷 수 $N_{syn}$, 응답 ACK 수 $N_{ack}$, 고유 목적지 포트 수 $P_{uniq}$, 고유 목적지 호스트 수 $H_{uniq}$를 집계한다.
   - 수직 스캔: $P_{uniq} \ge 15$ 이고 $N_{syn} / \max(1, N_{ack}) \ge 3.0$.
   - 수평 스캔: 동일 포트 대상 $H_{uniq} \ge 10$ 이고 $N_{syn} / \max(1, N_{ack}) \ge 3.0$.

4. **평문 자격 정보 및 비정상 HTTP 노출 (`DET_CLEARTEXT`, Cleartext Exposure & Volume Exfiltration)**:
   - 포트 80/8080/21/23 비암호화 트래픽에서 HTTP `Authorization: Basic`, 평문 인증 파라미터 키, 또는 분류 마커(`<conceptual_placeholder>`)를 탐지하며, 저장 시 값은 마스킹한다.

5. **ARP MAC-IP 매핑 충돌 (`DET_ARP_CONFLICT`, Network Reconnaissance & L2 Anomalies)**:
   - 캡처 구간 내 ARP 응답 패킷에서 동일 `sender_ip`에 서로 다른 `sender_mac`이 2개 이상 관측되면 즉시 `CRITICAL` 경보(`score = 0.95`)를 기록한다.

6. **외부 송수신 바이트 비대칭 유출 (`DET_EXFIL`, Cleartext Exposure & Volume Exfiltration)**:
   - 내부 호스트(`10.0.0.0/8`, `192.168.0.0/16`)에서 외부 호스트로 전송된 총 송신 바이트 $B_{out}$과 수신 바이트 $B_{in}$을 집계한다.
   - 비대칭 비율 $R = \frac{B_{out}}{B_{out} + B_{in}}$. $B_{out} \ge 64\text{ KB}$(합성 캡처 기준)이고 $R \ge 0.85$이면 `HIGH` 경보(`score = clamp(R)`)를 생성한다.

### 4.3 미니 BPF 필터 문법 (AST, `bpf_filter.py`)
- 지원 문법(재귀 하강 파서):
  - `expr := or_expr`
  - `or_expr := and_expr ( 'or' and_expr )*`
  - `and_expr := not_expr ( 'and' not_expr )*`
  - `not_expr := 'not' not_expr | '(' expr ')' | predicate`
  - `predicate := proto | ('ip.src' | 'ip.dst' | 'ip.addr' | 'port' | 'tcp.port' | 'udp.port' | 'len' | 'contains') op value`
  - `proto := 'tcp' | 'udp' | 'dns' | 'http' | 'tls' | 'arp' | 'icmp'`
  - `op := '==' | '!=' | '>' | '<' | '>=' | '<='`
- `eval()`을 일절 쓰지 않고 순수 AST 노드 평가기로만 실행한다.

### 4.4 Force-Directed 토폴로지 그래프 물리 파라미터 (`TopologyCanvas.tsx`)
- 쿨롱 반발력 상수 `k_repel = 4800`, 훅 스프링 인력 `k_spring = 0.045`, 목표 엣지 길이 `rest_len = 130 px`, 중심 중력 `gravity = 0.015`, 속도 감쇠 `damping = 0.86`, 수렴 정지 임계치 `max_velocity < 0.25 px/frame`.

---

## Section 5. API / CLI / MCP Interface Contract

### 5.1 REST API (`http://127.0.0.1:8106`)

| Method | Endpoint | 요청 | 응답 | 에러 |
| :--- | :--- | :--- | :--- | :---: |
| `GET` | `/api/health` | 없음 | `{"status":"ok","captures":3}` | `500` |
| `GET` | `/api/captures` | 없음 | `{"items":[...]}` | `500` |
| `POST` | `/api/captures/upload` | `multipart/form-data` (`file`) | `201 {"capture_id":4,"packet_count":240,"finding_count":2}` | `400`, `413` |
| `GET` | `/api/captures/{id}/packets` | `?filter=tcp and port == 443&limit=200&offset=0` | `{"total":48,"items":[PacketRow]}` | `400`, `404` |
| `GET` | `/api/captures/{id}/packets/{frame_no}` | Path | `{"packet":PacketRow,"layers":{...},"raw_hex":"..."}` | `404` |
| `GET` | `/api/captures/{id}/streams/{stream_key}` | Path | `{"stream_key":"...","segments":[{"direction":"C2S","text":"...","hex":"..."}]}` | `404` |
| `GET` | `/api/captures/{id}/topology` | Path | `{"nodes":[TopologyNode],"edges":[TopologyEdge]}` | `404` |
| `GET` | `/api/captures/{id}/findings` | Path | `{"items":[...]}` | `404` |

---

## Section 6. Synthetic Seed / Offline Fallback Spec

`seed_pcap_generator.py`는 순수 파이썬으로 유효한 Ethernet+IP+TCP/UDP/ARP 프레임을 조립해 3종의 테스트 PCAP 파일(`data/captures/`)을 생성한다. 실제 악성 페이로드는 넣지 않고 통계적 타이밍/엔트로피/비율 특성만 재현한다.

1. `capture_01_beacon_dns.pcap` (약 220패킷): 정상 HTTPS/DNS 트래픽 + 15초 고정 주기(`±0.4s`) 12회 반복 연결(비콘 통계 테스트) + 고엔트로피 36자 서브도메인 TXT 질의 16회(DNS 엔트로피 테스트).
2. `capture_02_scan_arp.pcap` (약 160패킷): 정상 내부 웹 트래픽 + 단일 호스트에서 24개 포트 SYN-only 프로브(포트 스캔 테스트) + 동일 게이트웨이 IP에 두 개 MAC이 응답하는 ARP 프레임 4건(ARP 충돌 테스트).
3. `capture_03_cleartext_exfil.pcap` (약 190패킷): 정상 트래픽 + 평문 HTTP 모의 인증 헤더(`<conceptual_placeholder>`) 2건 + 내부 호스트에서 외부 IP로 96 KB 단방향 송신 스트림(비대칭 유출 테스트).

---

## Section 7. UI/UX & Visual Design Spec

- **컬러 팔레트 (Signal Oscilloscope Dark)**:
  - Background: `#070B12`, Surface: `#0F172A`, Border: `#1E293B`
  - TCP: `#38BDF8`, UDP/DNS: `#A78BFA`, TLS: `#34D399`, ARP/Alert: `#F43F5E`, HTTP Warning: `#F59E0B`
- **레이아웃**: 상단 캡처 선택기 및 BPF 미니 필터 바(실시간 구문 오류 하이라이트) + 상단 2분할(좌: Force-Directed 토폴로지 캔버스, 우: 6종 헌팅 탐지 결과 카드) + 하단 2분할(좌: 가상 스크롤 패킷 테이블, 우: Hex+ASCII 16바이트 인스펙터 및 TCP Stream Follow 모달 버튼).

---

## Section 8. Security & Edge-Case Hardening

1. **업로드 및 메모리 상한**: PCAP/PCAPNG 파일 최대 `20 MB`, 단일 캡처 파싱 최대 `50,000` 패킷 상한.
2. **잘린 패킷 방어**: 선언된 `incl_len`이 파일 잔여 바이트보다 크거나 IP 헤더 길이(`IHL < 5`)가 손상된 경우 500 예외 대신 안전하게 해당 프레임만 경고 처리한다.
3. **BPF 파서 안전성**: 재귀 깊이 상한(`max_depth = 16`), 문자열 길이 상한(`512자`), 동적 코드 실행(`eval`) 완전 배제.

---

## Section 9. Verification & Adversarial Audit Plan

- **필수 `pytest` 테스트 (14건 이상)**:
  1. PCAP 라이터/디코더 왕복 및 PCAPNG Enhanced Packet Block 파싱 검증.
  2. Ethernet/IPv4/TCP/UDP/DNS/ARP/TLS ClientHello SNI 및 핑거프린트 디코딩 검증.
  3. 6종 탐지기 개별 수학 공식 검증(비콘 주기 점수, Shannon Entropy, SYN/ACK 스캔, 평문 노출, ARP 충돌, 바이트 비대칭).
  4. BPF 미니 필터 AST 평가(`and`/`or`/`not`/괄호/비교연산/구문오류 400).
  5. 잘린 PCAP 파일 안전 처리 및 3종 시드 캡처 API 통합 검증.
- **필수 `vitest` 테스트 (4건 이상)**:
  6. `FilterBar` 구문 검증 피드백, `HexAsciiInspector` 오프셋 렌더링, `TopologyCanvas` 마운트, 빈 캡처 안내 화면.
- **런타임 스모크 & 감사**: 포트 `8106`/`5105` 기동 후 `/api/captures`, `/api/captures/1/topology`, `/api/captures/1/findings` 200 응답 확인 및 포트 정리.

---

## Section 10. One-Click Run (`start.ps1`) & GitHub Repo Metadata

- **GitHub Description**: `Pure-Python PCAP/PCAPNG packet analyzer and network threat hunting workbench with statistical anomaly detectors, BPF-style filter AST, and force-directed topology graph.`
- **Topics**: `pcap`, `network-analysis`, `packet-inspector`, `threat-hunting`, `fastapi`, `react`, `typescript`, `canvas`
- **README 구성**: 순수 파이썬 패킷 파이프라인 개요, 6종 통계 탐지 수식 요약, 미니 BPF 필터 문법표, 원클릭 실행법(`.\start.ps1`).
- **`start.ps1` 흐름**: UTF-8 헤더 -> 포트(`8106`, `5105`) 정리 -> `.venv` 준비 -> 3종 합성 PCAP 시드 생성 -> 백엔드(`8106`) 및 프론트(`5105`) 기동 및 종료 정리.
