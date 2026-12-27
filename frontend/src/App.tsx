import { useEffect, useRef, useState } from 'react'
import { FileUp, FolderOpen, RefreshCw, TriangleAlert } from 'lucide-react'
import { api, bytes, message, safe, type Capture } from './api/client'
import type { PacketRow } from './types/packet'
import FilterBar from './components/FilterBar'
import TopologyCanvas from './components/TopologyCanvas'
import PacketTable from './components/PacketTable'
import HexAsciiInspector from './components/HexAsciiInspector'
import TcpFollowModal from './components/TcpFollowModal'
import HuntingFindingsPanel from './components/HuntingFindingsPanel'

function useQuery<T>(key: string | undefined, run: (s: AbortSignal) => Promise<T>) {
  const [revision, refresh] = useState(0)
  const [state, set] = useState<{ key: string; result?: T; error?: string }>()
  const load = useRef(run)
  load.current = run
  const queryId = key === undefined ? undefined : revision + ':' + key
  useEffect(() => {
    if (queryId === undefined) return
    const controller = new AbortController()
    load
      .current(controller.signal)
      .then((result) => {
        if (!controller.signal.aborted) set({ key: queryId, result })
      })
      .catch((error) => {
        if (!controller.signal.aborted) set({ key: queryId, error: message(error) })
      })
    return () => controller.abort()
  }, [queryId])
  return {
    ...(state?.key === queryId ? state : undefined),
    busy: queryId !== undefined && state?.key !== queryId,
    retry: () => refresh((r) => r + 1),
  }
}
function Status({ name, state }: { name: string; state: { error?: string; retry: () => void } }) {
  return (
    <section className="panel status">
      <div className="head">
        <h2>{name}</h2>
      </div>
      {state.error ? (
        <div role="alert">
          {state.error}
          <button onClick={state.retry}>
            <RefreshCw />
            다시 시도
          </button>
        </div>
      ) : (
        <p role="status" className="empty">
          불러오는 중…
        </p>
      )}
    </section>
  )
}
function Workbench({ capture }: { capture: Capture }) {
  const id = capture.id
  const [filter, query] = useState('')
  const [host, selectHost] = useState('')
  const [frame, select] = useState<PacketRow>()
  const [stream, follow] = useState('')
  const findings = useQuery(String(id), (s) => api.findings(id, s))
  const graph = useQuery(filter, (s) => api.topology(id, filter, s))
  const detail = useQuery(frame && String(frame.frame_no), (s) => api.frame(id, frame!.frame_no, s))
  function apply(text: string) {
    if (text === filter) return
    selectHost('')
    select(undefined)
    query(text)
  }
  return (
    <>
      <div className="tools">
        <div className="stats">
          <div>
            <small>{capture.is_seed ? '합성 캡처' : '내 캡처'}</small>
            <strong>{capture.file_format.toUpperCase()}</strong>
          </div>
          <div>
            <small>총 패킷</small>
            <strong>{capture.packet_count.toLocaleString('ko-KR')}</strong>
          </div>
          <div>
            <small>전송 크기</small>
            <strong>{bytes(capture.total_bytes)}</strong>
          </div>
          <div>
            <small>기록 시간</small>
            <strong>
              {capture.duration_sec.toLocaleString('ko-KR', { maximumFractionDigits: 3 })} s
            </strong>
          </div>
        </div>
        <FilterBar value={filter} apply={apply} />
      </div>
      {capture.warning_count > 0 && (
        <details className="warnings">
          <summary>
            <TriangleAlert />
            분석 경고 {capture.warning_count}건
          </summary>
          {capture.warnings.map((warning, i) => (
            <p key={i}>{safe(warning)}</p>
          ))}
        </details>
      )}
      <div className="workspace">
        {graph.result ? (
          <TopologyCanvas graph={graph.result} selected={host} select={selectHost} apply={apply} />
        ) : (
          <Status name="통신 토폴로지" state={graph} />
        )}
        {findings.result ? (
          <HuntingFindingsPanel findings={findings.result.items} apply={apply} />
        ) : (
          <Status name="이상 징후" state={findings} />
        )}
        <PacketTable
          key={filter}
          capture={id}
          filter={filter}
          selected={frame?.frame_no}
          select={select}
        />
        {detail.error ? (
          <Status name="프레임 검사" state={detail} />
        ) : (
          <HexAsciiInspector
            key={frame?.frame_no}
            detail={detail.result}
            busy={detail.busy}
            follow={follow}
          />
        )}
        {stream && <TcpFollowModal stream={stream} capture={id} close={() => follow('')} />}
      </div>
    </>
  )
}
export default function App() {
  const [choice, choose] = useState<number>()
  const [uploading, busy] = useState(false)
  const [error, bad] = useState('')
  const input = useRef<HTMLInputElement>(null)
  const list = useQuery('captures', api.captures)
  const captures = list.result?.items ?? []
  const capture = captures.find((item) => item.id === choice) ?? captures[0]
  async function upload(file: File) {
    busy(true)
    bad('')
    try {
      const { capture_id } = await api.upload(file)
      choose(capture_id)
      list.retry()
    } catch (e) {
      bad(message(e))
    } finally {
      busy(false)
    }
  }
  return (
    <main>
      <header>
        <h1>
          <img src="/mark.svg" width="36" height="36" alt="" />
          Packet Pulse
        </h1>
        <span className="local">로컬 파일 분석</span>
        <div className="chooser">
          <select
            aria-label="캡처 선택"
            value={capture?.id ?? ''}
            disabled={!captures.length || uploading}
            onChange={(e) => {
              bad('')
              choose(Number(e.target.value))
            }}
          >
            {!captures.length ? (
              <option value="">{list.busy ? '캡처 조회 중…' : '캡처 없음'}</option>
            ) : (
              captures.map((item) => (
                <option value={item.id} key={item.id}>
                  #{item.id} {safe(item.filename)}
                </option>
              ))
            )}
          </select>
          <input
            type="file"
            accept=".pcap,.pcapng"
            aria-label="캡처 파일"
            hidden
            ref={input}
            onChange={(e) => {
              const file = e.target.files?.[0]
              e.target.value = ''
              if (file) void upload(file)
            }}
          />
          <button
            className="primary"
            disabled={uploading || list.busy}
            onClick={() => input.current?.click()}
          >
            <FileUp />
            {uploading ? '분석 중…' : '파일 열기'}
          </button>
        </div>
      </header>
      {error && <div role="alert">{error}</div>}
      {list.error ? (
        <Status name="캡처 목록" state={list} />
      ) : capture ? (
        <Workbench key={capture.id} capture={capture} />
      ) : list.busy ? (
        <p role="status" className="empty">
          캡처 목록을 불러오는 중입니다.
        </p>
      ) : (
        <section className="welcome">
          <FolderOpen />
          <h2>분석할 캡처가 없습니다.</h2>
          <p>파일 열기에서 PCAP 또는 PCAPNG 파일을 선택하세요.</p>
          <p>
            합성 캡처는 백엔드에서 <code>python -m app.cli seed</code>를 실행한 뒤 목록을 새로 고치면 열
            수 있습니다.
          </p>
          <button onClick={list.retry}>
            <RefreshCw />
            목록 새로 고침
          </button>
        </section>
      )}
      <footer>
        PCAP · PCAPNG <span>파일당 최대 20 MB · 50,000패킷</span>
      </footer>
    </main>
  )
}
