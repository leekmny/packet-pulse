import { useEffect, useMemo, useRef, useState } from 'react'
import { X } from 'lucide-react'
import { api, message, safe, type Segment } from '../api/client'
import { splitHex } from './HexAsciiInspector'

interface Excerpt {
  direction: Segment['direction']
  source: string
  from: number
  to: number
}

// Keep a large binary stream as slices into the server response. Only the
// visible page is expanded to printable hex rows or escaped control codes.
function streamPages(segments: Segment[], direction: string, hex: boolean) {
  const pages: Excerpt[][] = []
  const capacity = hex ? 8192 : 16384
  let page: Excerpt[] = [],
    remaining = 0
  for (const segment of segments) {
    if (direction && segment.direction !== direction) continue
    const source = hex ? segment.hex : segment.text
    let from = 0
    while (from < source.length) {
      if (remaining < 2 || page.length >= 24) {
        page = []
        pages.push(page)
        remaining = capacity
      }
      const take = Math.min(source.length - from, remaining)
      let to = from + take
      if (
        !hex &&
        to < source.length &&
        source.charCodeAt(to - 1) >= 0xd800 &&
        source.charCodeAt(to - 1) <= 0xdbff
      )
        to--
      page.push({ direction: segment.direction, source, from, to })
      remaining -= to - from
      from = to
    }
  }
  return pages
}

export default function TcpFollowModal({
  capture,
  stream,
  close,
}: {
  capture: number
  stream: string
  close: () => void
}) {
  const [segments, set] = useState<Segment[]>()
  const [direction, filter] = useState(''),
    [hex, toggle] = useState(false),
    [error, bad] = useState('')
  const ref = useRef<HTMLDialogElement>(null)
  const [page, go] = useState(0)
  useEffect(() => {
    const element = ref.current!
    if (element.showModal) element.showModal()
    else element.setAttribute('open', '')
    const ctrl = new AbortController()
    api
      .stream(capture, stream, ctrl.signal)
      .then((v) => {
        if (!ctrl.signal.aborted) set(v.segments)
      })
      .catch((e) => {
        if (!ctrl.signal.aborted) bad(message(e))
      })
    return () => {
      ctrl.abort()
      element.close?.()
    }
  }, [capture, stream])
  const pages = useMemo(
    () => segments && streamPages(segments, direction, hex),
    [segments, direction, hex],
  )
  const items = pages?.[page]
  return (
    <dialog
      aria-label="TCP 스트림"
      ref={ref}
      onCancel={close}
      onClick={(e) => {
        if (e.currentTarget === e.target) close()
      }}
    >
      <div className="head">
        <h2>TCP 스트림</h2>
        <button aria-label="닫기" onClick={close}>
          <X />
        </button>
      </div>
      <div className="stream">
        <code>{safe(stream)}</code>
        <div className="tabs">
          <select
            aria-label="스트림 방향"
            value={direction}
            onChange={(e) => {
              go(0)
              filter(e.target.value)
            }}
          >
            <option value="">양방향</option>
            <option value="C2S">클라이언트 → 서버</option>
            <option value="S2C">서버 → 클라이언트</option>
          </select>
          <button
            aria-pressed={!hex}
            onClick={() => {
              if (hex) go(0)
              toggle(false)
            }}
          >
            Text
          </button>
          <button
            aria-pressed={hex}
            onClick={() => {
              if (!hex) go(0)
              toggle(true)
            }}
          >
            Hex
          </button>
        </div>
        {pages && pages.length > 1 && (
          <div className="pagination">
            <button disabled={page === 0} onClick={() => go(page - 1)}>
              이전
            </button>
            <small aria-live="polite">
              {page + 1} / {pages.length}
            </small>
            <button disabled={page + 1 === pages.length} onClick={() => go(page + 1)}>
              다음
            </button>
          </div>
        )}
        {error ? (
          <p role="alert">{error}</p>
        ) : !pages ? (
          <p>스트림 재조립 중…</p>
        ) : !items ? (
          <p>이 방향의 데이터가 없습니다.</p>
        ) : (
          items.map((s, i) => (
            <article key={i}>
              <small className={s.direction}>
                {s.direction === 'C2S' ? '클라이언트 → 서버' : '서버 → 클라이언트'}
              </small>
              <pre dir="ltr">
                {hex
                  ? splitHex(s.source.slice(s.from, s.to), s.from / 2)
                      .map((line) => line.offset + '  ' + line.hex)
                      .join('\n')
                  : safe(s.source.slice(s.from, s.to))}
              </pre>
            </article>
          ))
        )}
      </div>
    </dialog>
  )
}
