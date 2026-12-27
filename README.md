# Packet Pulse

PCAP과 PCAPNG 파일을 열어 호스트 사이의 연결을 살펴보고, 관심 있는 프레임을 TCP 스트림까지 따라가는 로컬 분석 도구입니다. 파일을 읽는 순수 Python 파서로 동작합니다. 패킷 캡처 드라이버나 Wireshark를 설치할 필요가 없습니다.

![패킷 목록과 호스트 토폴로지, 탐지 근거, 바이트 검사기](docs/overview.png)

## Windows에서 시작하기

PowerShell에서 저장소 루트로 이동합니다. Python 3.11 이상, Node.js 22.12 이상을 권장합니다. 처음 실행할 때 의존성을 내려받습니다.

```powershell
.\start.ps1
```

스크립트가 가상환경을 준비하고 합성 캡처 3개를 만든 뒤 서버를 시작합니다. [화면](http://127.0.0.1:5105)과 [API 문서](http://127.0.0.1:8106/docs)를 열 수 있습니다. `Ctrl+C`로 이 창에서 실행한 서버를 종료합니다. `.\start.ps1 -Smoke`는 샘플 조회까지 마치고 종료합니다.

1. 첫 번째 캡처에서 `tcp and port == 443`을 적용합니다. 48개 프레임 중 하나를 선택해 **프로토콜 계층**에서 TLS 서버 이름과 지문을 확인합니다.
2. 필터를 지우고 호스트를 선택합니다. 그래프에서 노드를 끌어 겹친 연결을 구분하거나 **이 호스트만**으로 목록을 좁힐 수 있습니다.
3. 두 번째 캡처에서 `arp`를 적용해 응답 4개를 비교합니다. HTTP 프레임을 선택하고 **TCP 스트림**에서 양방향 내용을 확인합니다.
4. 세 번째 캡처에서 `http`로 모의 인증 헤더의 마스킹을 확인합니다. 바이트 검사기는 한 줄에 16바이트를 표시합니다.

## 분석 과정

```mermaid
flowchart LR
  F[합성 또는 업로드한 파일] --> P[PCAP · PCAPNG]
  P --> E[Ethernet · ARP · IPv4]
  E --> T[TCP 재조립 · UDP · ICMP]
  T --> M[DNS · HTTP · TLS 메타데이터와 마스킹]
  M --> H[통계 탐지기 6종]
  H --> D[(SQLite WAL)]
  D --> B[필터 구문 트리]
  B --> V[Canvas 토폴로지와 패킷 검사기]
```

클래식 PCAP의 마이크로초·나노초 헤더와 PCAPNG의 SHB·IDB·EPB를 지원합니다. 링크 형식은 Ethernet입니다. TLS ClientHello에서 GREASE를 제외한 버전·암호군·확장·곡선·포인트 형식을 연결해 JA3 방식의 식별자를 계산합니다. 암호화한 애플리케이션 내용은 읽지 않습니다.

합성 파일은 `data/captures/`, 분석 기록은 `data/packetpulse.db`에 둡니다. 실행 전에 `PACKETPULSE_CAPTURE_DIR`과 `PACKETPULSE_DB_PATH` 환경 변수로 변경할 수 있습니다. 업로드한 원본을 별도 파일로 보관하지 않습니다. DB에는 IP, 호스트명과 마스킹을 거친 프레임 바이트가 남습니다. 민감한 정보가 모두 제거된다는 보장은 없으므로 분석 권한이 있는 파일만 사용하고 DB와 내보내기 결과를 보호하세요.

HTTP 쿼리·본문과 Host 외 헤더 값, 해석할 수 없는 TCP 내용, DNS 추가 레코드, TLS ClientHello의 가변 내용 등은 원래 길이를 유지해 별표로 바꿉니다. 해석한 정보는 프로토콜 계층에서 별도로 확인할 수 있습니다. 따라서 화면의 Hex와 ASCII는 업로드 원본과 다를 수 있습니다.

### 탐지 결과 읽기

| 탐지기 | 계산과 기준 | 샘플 |
| --- | --- | --- |
| `DET_BEACON` | 연결 6회 이상에서 시간 규칙성 50%, 크기 균일성 30%, 빈도 20%를 합산합니다. 0.72 이상이면 경고합니다. | 01 · 220개 |
| `DET_DNS_TUNNEL` | 하위 도메인의 평균 엔트로피, 최대 라벨 길이, 고유 비율, TXT·NULL 비율에 35·25·25·15%를 적용합니다. 기준은 0.65입니다. | 01 |
| `DET_PORTSCAN` | 60초 동안 SYN과 응답 ACK의 비가 3 이상이고 목적지 포트 15개 이상 또는 같은 포트의 호스트 10개 이상일 때 표시합니다. | 02 · 160개 |
| `DET_ARP_CONFLICT` | 하나의 ARP 응답 IP에서 서로 다른 송신 MAC이 둘 이상이면 0.95로 표시합니다. | 02 |
| `DET_CLEARTEXT` | 80·8080·21·23번 포트에서 평문 인증 필드 또는 모의 표식을 확인합니다. | 03 · 190개 |
| `DET_EXFIL` | 10/8 또는 192.168/16에서 외부로 64 KiB 이상 송신하고 전체 송수신에서 송신이 85% 이상이면 표시합니다. | 03 |

점수와 경고는 해당 파일에서 관찰한 통계로, 주기적인 상태 확인이나 정상적인 백업도 기준을 넘을 수 있습니다. [설계서](DESIGN.md)에서 중간 지표와 수식을 확인할 수 있습니다.

### 미니 BPF 필터

| 입력 | 의미 |
| --- | --- |
| `tcp`, `udp`, `dns`, `http`, `tls`, `arp`, `icmp` | 전송·응용 계층을 함께 조회합니다. |
| `ip.src == 10.42.0.7`, `ip.dst != 192.0.2.9`, `ip.addr == 10.42.0.7` | IPv4 출발지·목적지·양쪽 주소 |
| `port == 443`, `tcp.port >= 1024`, `udp.port == 53` | 방향 구분 없이 포트 비교 |
| `len >= 128 and not (dns or arp)` | 프레임 크기와 논리식 |
| `contains == "status"`, `contains != "demo"` | 요약과 마스킹한 프레임에서 대소문자를 구분하지 않고 부분 검색 |

연산자 우선순위는 괄호, `not`, `and`, `or` 순입니다. 수치와 주소에는 `== != > < >= <=`를 사용합니다. 양쪽을 비교하는 `!=`는 어느 쪽도 일치하지 않아야 참입니다. 비교할 필드가 없으면 거짓입니다. 필터는 최대 512자, 중첩은 16단계입니다. SQL이나 실행 코드로 변환하지 않습니다.

## CLI와 REST

최초 실행을 마친 뒤 `backend` 폴더에서 사용합니다. `seed --force`는 합성 기록만 갱신합니다. `analyze`는 새 기록을 하나 추가합니다. `export`는 프레임 원문 없이 요약, 탐지 결과와 토폴로지를 내보냅니다. `--out`을 생략하면 UTF-8 JSON을 표준 출력에 씁니다.

```powershell
Set-Location backend
$py = '.\.venv\Scripts\python.exe'
& $py -m app.cli seed
& $py -m app.cli packets 1 --filter 'tcp and port == 443' --limit 10
& $py -m app.cli analyze ..\data\captures\capture_02_scan_arp.pcap
& $py -m app.cli export 1 --out ..\data\report.json
```

`GET /api/captures`로 ID를 확인합니다. `POST /api/captures/upload`에는 multipart `file` 하나를 보냅니다. `GET /api/filters/validate?filter=tls`로 구문을 검사합니다. 오류 응답은 HTTP 400과 0부터 시작하는 문자 위치 `error.position`을 포함합니다. 캡처별 정보는 `GET /api/captures/{id}` 뒤에 아래 경로를 붙여 조회합니다.

| 경로 | 내용 |
| --- | --- |
| `/packets?filter=tls&limit=200&offset=0` | 필터와 페이지를 적용한 목록, 최대 1,000개 |
| `/packets/{frame_no}` | 프로토콜 계층, 요약, 마스킹 후 바이트 |
| `/streams/{stream_key}` | 방향별 TCP 세그먼트 |
| `/topology?filter=tls`, `/findings` | 현재 필터의 호스트와 연결, 캡처 전체의 탐지 근거 |

파일 상한은 20 MiB와 50,000패킷입니다. 읽을 수 없는 프레임은 경고로 남기며, 다음 레코드의 경계를 알 수 없으면 그 지점에서 읽기를 멈춥니다. 화면은 상위 120개 호스트와 360개 연결을 우선 표시합니다.

## 검증

`backend`의 활성 가상환경에서 `python -m pip install -r requirements.txt -r requirements-dev.txt` 후 `python -m pytest -q`를 실행합니다. uv 환경에서는 `uv pip install -r requirements.txt -r requirements-dev.txt`를 사용해도 됩니다. `frontend`에서는 `npm ci`, `npx tsc --noEmit`, `npm test -- --run`, `npm run build` 순으로 검증합니다.

[자체 감사](AUDIT_REPORT.md) · [MIT 라이선스](LICENSE)
