import { useState } from 'react'
import { GitFork } from 'lucide-react'
import { safe, type Frame } from '../api/client'
const BLOCK = 16
export function splitHex(input: string, base = 0) {
  const hex = input.replace(/\s/g, '').toUpperCase()
  const result: { offset: string; hex: string; ascii: string }[] = []
  if (hex.length % 2 || !/^[A-F0-9]*$/.test(hex)) return result
  for (let i = 0; i < hex.length; i += 2 * BLOCK) {
    const bytes = hex.slice(i, i + 2 * BLOCK).match(/../g) ?? []
    const ascii = bytes
      .map((byte) => {
        const v = parseInt(byte, 16)
        return v >= 32 && v < 127 ? String.fromCharCode(v) : '.'
      })
      .join('')
    result.push({
      offset: (base + i / 2).toString(16).toUpperCase().padStart(4, '0'),
      hex: bytes.join(' '),
      ascii,
    })
  }
  return result
}
export default function HexAsciiInspector({
  detail,
  follow,
  busy = false,
}: {
  detail?: Frame
  follow: (key: string) => void
  busy?: boolean
}) {
  const [layers, show] = useState(false)
  const [page, setPage] = useState(0)
  const stream = detail?.packet.stream_key
  const raw = detail?.raw_hex.replace(/\s/g, '') ?? ''
  const size = 4096
  const rows = splitHex(raw.slice(page * size * 2, (page + 1) * size * 2), page * size)
  return (
    <section className="panel inspector">
      <div className="head">
        <h2>프레임 검사 {detail && <small>#{detail.packet.frame_no}</small>}</h2>
        <button disabled={!stream} onClick={() => stream && follow(stream)}>
          <GitFork />
          TCP 스트림
        </button>
      </div>
      {!detail ? (
        <p className="empty">{busy ? '프레임을 읽고 있습니다.' : '목록에서 패킷을 선택하세요.'}</p>
      ) : (
        <>
          <div className="tabs">
            <button aria-pressed={!layers} onClick={() => show(false)}>
              Hex + ASCII
            </button>
            <button aria-pressed={layers} onClick={() => show(true)}>
              프로토콜 계층
            </button>
            <small>{detail.packet.length} B</small>
          </div>
          {layers ? (
            <div className="layers">
              {Object.entries(detail.layers).map(([key, value]) => (
                <details key={key} open>
                  <summary>{key}</summary>
                  <pre>{safe(JSON.stringify(value, null, 2))}</pre>
                </details>
              ))}
            </div>
          ) : (
            <>
              <div className="hex" key={page}>
                {!rows.length ? (
                  <p>표시할 바이트가 없습니다.</p>
                ) : (
                  rows.map((line) => (
                    <div className="hex-row" key={line.offset}>
                      <b>{line.offset}</b>
                      <code>{line.hex}</code>
                      <span>{line.ascii}</span>
                    </div>
                  ))
                )}
              </div>
              {raw.length > size * 2 && (
                <div className="pagination">
                  <button disabled={!page} onClick={() => setPage(page - 1)}>
                    이전
                  </button>
                  <small>
                    {page + 1} / {Math.ceil(raw.length / (size * 2))}
                  </small>
                  <button
                    disabled={(page + 1) * size * 2 >= raw.length}
                    onClick={() => setPage(page + 1)}
                  >
                    다음
                  </button>
                </div>
              )}
            </>
          )}
        </>
      )}
    </section>
  )
}
