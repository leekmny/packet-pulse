import { Crosshair } from 'lucide-react'
import { safe, type Finding } from '../api/client'

const detectors: Record<string, string> = {
  DET_BEACON: '주기적 신호',
  DET_DNS_TUNNEL: 'DNS 엔트로피',
  DET_PORTSCAN: '포트 접근 이상',
  DET_CLEARTEXT: '평문 노출',
  DET_ARP_CONFLICT: 'ARP 충돌',
  DET_EXFIL: '송신량 편중',
}
export default function HuntingFindingsPanel({
  findings,
  apply,
}: {
  findings: Finding[]
  apply: (v: string) => void
}) {
  const detected = new Set(findings.map((f) => f.detector_id))
  return (
    <section className="panel findings">
      <div className="head">
        <h2>
          이상 징후 <small>{findings.length}건</small>
        </h2>
        <small>전체 캡처 기준</small>
      </div>
      <div className="checks">
        {Object.entries(detectors).map(([id, label]) => (
          <span key={id} title={id} className={detected.has(id) ? 'hit' : ''}>
            {label}
          </span>
        ))}
      </div>
      <div className="cards">
        {!findings.length && <p className="empty">여섯 가지 탐지 기준에 해당하는 항목이 없습니다.</p>}
        {findings.map((f, i) => (
          <details key={f.id ?? i} className="finding">
            <summary>
              <span className={'flag ' + f.severity}>{f.severity}</span>
              <span>
                <strong>{detectors[f.detector_id] ?? f.detector_id}</strong>
                <code>
                  {f.src_ip ?? '—'} → {f.dst_ip ?? '여러 대상'}
                </code>
              </span>
              <b>{f.score.toFixed(3)}</b>
            </summary>
            <div className="metric">
              <span>{f.category}</span>
              <p>{safe(f.summary)}</p>
              <pre>{safe(JSON.stringify(f.metrics, null, 2))}</pre>
              {f.src_ip && (
                <button
                  onClick={() =>
                    apply('ip.src == ' + f.src_ip + (f.dst_ip ? ' and ip.dst == ' + f.dst_ip : ''))
                  }
                >
                  <Crosshair />
                  관련 패킷
                </button>
              )}
            </div>
          </details>
        ))}
      </div>
    </section>
  )
}
