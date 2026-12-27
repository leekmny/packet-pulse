import { useEffect, useRef, useState } from 'react'
import { api, color, message, safe, type Page } from '../api/client'
import type { PacketRow } from '../types/packet'
const ROW = 32,
  GROUP = 200
interface Props {
  capture: number
  filter: string
  selected?: number
  select: (row: PacketRow | undefined) => void
}
const address = (ip: string | null, port: number | null) =>
  (ip ?? '—') + (port != null ? ':' + port : '')

export default function PacketTable({ capture, filter, selected, select }: Props) {
  const [data, show] = useState<Page & { offset: number }>()
  const [top, scroll] = useState(0),
    [error, bad] = useState(''),
    [retry, attempt] = useState(0)
  const [waiting, load] = useState(true)
  const [origin, setOrigin] = useState(0)
  const pane = useRef<HTMLDivElement>(null),
    choose = useRef(select)
  choose.current = select
  const first = Math.floor(top / ROW)
  const offset = Math.max(0, Math.floor(first / GROUP) * GROUP - 6)
  const initialized = useRef(false)
  useEffect(() => {
    const ctrl = new AbortController()
    load(true)
    bad('')
    const timer = window.setTimeout(
      () => {
        api
          .packets(capture, filter, offset, ctrl.signal)
          .then((page) => {
            if (ctrl.signal.aborted) return
            show({ ...page, offset })
            if (!initialized.current) {
              initialized.current = true
              setOrigin(page.items[0]?.timestamp_sec ?? 0)
              choose.current(page.items[0])
            }
          })
          .catch((e) => {
            if (!ctrl.signal.aborted) bad(message(e))
          })
          .finally(() => {
            if (!ctrl.signal.aborted) load(false)
          })
      },
      offset ? 65 : 0,
    )
    return () => {
      ctrl.abort()
      clearTimeout(timer)
    }
  }, [capture, filter, offset, retry])
  const visible = (data?.items ?? []).filter(
    (_, i) => i + data!.offset >= first - 6 && i + data!.offset < first + 40,
  )
  return (
    <section className="panel packets">
      <div className="head">
        <h2>
          패킷 <small>{data ? data.total.toLocaleString('ko-KR') + '건' : '조회 중'}</small>
        </h2>
        {waiting ? (
          <small>불러오는 중…</small>
        ) : filter ? (
          <code className="query" title={safe(filter)}>
            {safe(filter)}
          </code>
        ) : (
          <small>전체 프레임</small>
        )}
      </div>
      {error && (
        <div role="alert">
          {error} <button onClick={() => attempt(retry + 1)}>다시 시도</button>
        </div>
      )}
      {!waiting && !error && !data?.total && <p className="empty">조건에 맞는 패킷이 없습니다.</p>}
      <div
        className="viewport"
        aria-label="패킷 목록"
        ref={pane}
        role="table"
        aria-rowcount={(data?.total ?? 0) + 1}
        onScroll={(e) => scroll(e.currentTarget.scrollTop)}
      >
        <div className="packet header" role="row">
          {['번호', '경과 (초)', '출발지', '목적지', '프로토콜', '바이트', '정보'].map((s, i) => (
            <span
              role="columnheader"
              key={s}
              title={i === 1 ? '조회 결과 첫 패킷부터 경과한 시간입니다.' : undefined}
            >
              {s}
            </span>
          ))}
        </div>
        <div className="virtual" style={{ height: (data?.total ?? 0) * ROW }}>
          {visible.map((p, i) => {
            const position = Math.max(data!.offset, first - 6) + i
            return (
              <div
                key={p.frame_no}
                role="row"
                aria-rowindex={position + 2}
                className="packet"
                style={{ top: position * ROW, height: ROW }}
                aria-current={p.frame_no === selected}
                onClick={() => select(p)}
              >
                <span role="cell">
                  <button
                    title={'프레임 ' + p.frame_no}
                    onKeyDown={(e) => {
                      if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return
                      e.preventDefault()
                      const next = e.key === 'ArrowDown' ? i + 1 : i - 1
                      if (visible[next]) {
                        select(visible[next])
                        const candidate =
                          e.key === 'ArrowDown'
                            ? e.currentTarget.closest('[role=row]')?.nextElementSibling
                            : e.currentTarget.closest('[role=row]')?.previousElementSibling
                        candidate?.querySelector('button')?.focus()
                      }
                    }}
                  >
                    {p.frame_no}
                  </button>
                </span>
                <span role="cell" title={String(p.timestamp_sec)}>
                  {(p.timestamp_sec - origin).toFixed(4)}
                </span>
                <span role="cell" title={address(p.src_ip, p.src_port)}>
                  {address(p.src_ip, p.src_port)}
                </span>
                <span role="cell" title={address(p.dst_ip, p.dst_port)}>
                  {address(p.dst_ip, p.dst_port)}
                </span>
                <span role="cell" style={{ color: color(p.protocol) }}>
                  {p.protocol}
                </span>
                <span role="cell">{p.length}</span>
                <span role="cell" title={safe(p.info_summary)}>
                  {safe(p.info_summary)}
                </span>
              </div>
            )
          })}
        </div>
      </div>
    </section>
  )
}
