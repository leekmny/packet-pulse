import { useEffect, useRef, useState } from 'react'
import { Filter, X } from 'lucide-react'
import { api, message, RequestError } from '../api/client'

const examples = [
  'tcp and port == 443',
  'dns or arp',
  'not (tls or http)',
  'ip.addr == 10.0.0.1',
  'len >= 128',
]
interface Props {
  value: string
  apply: (s: string) => void
}

export default function FilterBar({ value, apply }: Props) {
  const [draft, edit] = useState(value)
  const [accepted, set] = useState(value)
  const [issue, problem] = useState<{ reason: string; position?: number }>()
  const queued = useRef<string | undefined>(undefined)
  const submit = useRef(apply)
  submit.current = apply
  useEffect(() => {
    queued.current = undefined
    edit(value)
    set(value)
  }, [value])
  useEffect(() => {
    problem(undefined)
    if (!draft.trim()) {
      set('')
      return
    }
    const ctrl = new AbortController()
    const timer = setTimeout(() => {
      api
        .validate(draft, ctrl.signal)
        .then((t) => {
          if (ctrl.signal.aborted || !t.valid) return
          set(draft)
          if (queued.current === draft) {
            queued.current = undefined
            submit.current(draft.trim())
          }
        })
        .catch((e) => {
          if (!ctrl.signal.aborted)
            problem({ reason: message(e), position: e instanceof RequestError ? e.position : undefined })
        })
    }, 170)
    return () => {
      queued.current = undefined
      clearTimeout(timer)
      ctrl.abort()
    }
  }, [draft])
  const pending = !!draft.trim() && draft !== accepted
  const pos = issue?.position
  const text = Array.from(draft)
  return (
    <div className="filter-block">
      <form
        onSubmit={(e) => {
          e.preventDefault()
          if (issue) return
          if (pending) queued.current = draft
          else apply(draft.trim())
        }}
      >
        <div className={'expression' + (issue ? ' invalid' : '')}>
          <Filter />
          <input
            aria-label="BPF 필터"
            autoComplete="off"
            spellCheck={false}
            maxLength={512}
            aria-invalid={!!issue}
            aria-describedby={issue ? 'syntax-error' : undefined}
            placeholder="tcp and port == 443"
            value={draft}
            onChange={(e) => edit(e.target.value)}
          />
          {draft && (
            <button
              type="button"
              aria-label="필터 지우기"
              onClick={() => {
                edit('')
                apply('')
              }}
            >
              <X />
            </button>
          )}
        </div>
        <button className="primary" disabled={!!issue} aria-busy={!issue && pending}>
          적용
        </button>
      </form>
      {issue && (
        <div role="alert" id="syntax-error">
          {pos != null && (
            <code>
              {text.slice(0, pos).join('')}
              <mark>{text[pos] || '▏'}</mark>
              {text.slice(pos + 1).join('')}
            </code>
          )}
          {pos != null ? '문자 ' + (pos + 1) + ' · ' : ''}
          {issue.reason}
        </div>
      )}
      <details>
        <summary>필터 예시 및 문법</summary>
        <div>
          {examples.map((e) => (
            <button key={e} onClick={() => edit(e)}>
              {e}
            </button>
          ))}
        </div>
        <p>tcp, udp, dns, http, tls, arp, icmp를 and, or, not과 괄호로 조합하세요.</p>
        <p>
          ip.src, ip.dst, ip.addr, port, tcp.port, udp.port, len에 비교 연산자를 사용할 수 있습니다.
          문자열 검색은 contains == "문자열" 형태로 입력하세요.
        </p>
      </details>
    </div>
  )
}
