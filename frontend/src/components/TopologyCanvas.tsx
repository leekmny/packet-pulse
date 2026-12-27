import { useEffect, useRef, useState } from 'react'
import { Crosshair, RefreshCcw } from 'lucide-react'
import { bytes, color, type Graph } from '../api/client'
import { clamp, layout, limit, maxEdges, step, threshold, type Body, type Scene } from '../physics'

interface Props {
  graph: Graph
  selected: string
  select: (ip: string) => void
  apply: (filter: string) => void
}
function draw(
  c: CanvasRenderingContext2D,
  scene: Scene,
  width: number,
  height: number,
  selected: string,
  hover?: Body,
) {
  c.clearRect(0, 0, width, height)
  const focus = hover?.ip || selected
  for (const { source: a, target: b, edge } of scene.links) {
    const active = focus && (focus === a.ip || focus === b.ip)
    c.strokeStyle = edge.flagged ? '#f43f5e' : color(edge.protocol)
    c.globalAlpha = active ? 0.99 : focus ? 0.16 : edge.flagged ? 0.9 : 0.57
    c.lineWidth = Math.min(4, 0.7 + Math.log2(edge.packets + 1) * 0.42)
    c.beginPath()
    c.moveTo(a.x, a.y)
    c.lineTo(b.x, b.y)
    c.stroke()
    const dx = b.x - a.x,
      dy = b.y - a.y
    if (Math.hypot(dx, dy) > 45) {
      c.save()
      c.translate(a.x + dx * 0.65, a.y + dy * 0.65)
      c.rotate(Math.atan2(dy, dx))
      c.fillStyle = c.strokeStyle
      c.beginPath()
      c.moveTo(4, 0)
      c.lineTo(-4, -3)
      c.lineTo(-4, 3)
      c.closePath()
      c.fill()
      c.restore()
    }
  }
  c.globalAlpha = 1
  const labelBoxes: { x: number; y: number; w: number }[] = []
  c.font = '11px "JetBrains Mono", monospace'
  c.textBaseline = 'middle'
  for (const n of scene.nodes) {
    const active = n.ip === selected || n === hover
    const warning = n.alertCount > 0
    const stroke = warning ? '#fb7185' : '#38bdf8'
    c.strokeStyle = active ? '#f8fafc' : stroke
    c.fillStyle = warning ? '#461d36' : '#0b3553'
    c.lineWidth = active ? 3 : 1.5
    c.beginPath()
    c.arc(n.x, n.y, n.r, 0, Math.PI * 2)
    c.fill()
    c.stroke()
    c.fillStyle = stroke
    c.beginPath()
    c.arc(n.x, n.y, Math.max(2, n.r * 0.36), 0, Math.PI * 2)
    c.fill()
    if (active || warning) {
      c.strokeStyle = active ? '#f8fafc' : '#f43f5e80'
      c.lineWidth = 1
      c.beginPath()
      c.arc(n.x, n.y, n.r + 4, 0, Math.PI * 2)
      c.stroke()
    }
  }
  for (const n of [...scene.nodes].sort((a, b) => Number(b.ip === focus) - Number(a.ip === focus))) {
    const w = Math.min(c.measureText(n.ip).width + 10, width - 8)
    const x = clamp(n.x - w / 2, 4, width - w - 4)
    const y = n.y > height - 43 ? n.y - n.r - 23 : n.y + n.r + 6
    if (labelBoxes.some((b) => Math.abs(y - b.y) < 19 && x < b.x + b.w + 3 && x + w > b.x - 3)) continue
    if (labelBoxes.length > Math.floor((width * height) / 6700) && n.ip !== focus) continue
    labelBoxes.push({ x, y, w })
    c.fillStyle = '#070b12ee'
    c.fillRect(x, y, w, 17)
    c.fillStyle = n.ip === focus ? '#ffffff' : n.alertCount ? '#fda4af' : '#c4d4e7'
    c.fillText(n.ip, x + 5, y + 9, w - 10)
  }
}

export default function TopologyCanvas({ graph, selected, select, apply }: Props) {
  const canvas = useRef<HTMLCanvasElement>(null)
  const live = useRef({ selected, select })
  live.current = { selected, select }
  const redraw = useRef<() => void>(() => {})
  const [revision, reset] = useState(0)
  useEffect(() => {
    redraw.current()
  }, [selected])
  useEffect(() => {
    const el = canvas.current!
    const context = el.getContext('2d')
    if (!context) return
    const c = context
    let w = 0,
      h = 0,
      raf: number | null = null,
      frames = 0
    let scene: Scene = { nodes: [], links: [] }
    let held: Body | undefined, hover: Body | undefined
    let visible = true,
      settled = false
    const active = () => visible && !document.hidden
    function paint() {
      if (active()) draw(c, scene, w, h, live.current.selected, hover)
    }
    redraw.current = paint
    function schedule() {
      if (active() && !settled && raf === null && scene.nodes.length) raf = requestAnimationFrame(frame)
    }
    function frame() {
      raf = null
      if (!active()) return
      const speed = step(scene, w, h, held)
      settled = speed < threshold || ++frames >= 480
      paint()
      schedule()
    }
    function stop() {
      if (raf !== null) cancelAnimationFrame(raf)
      raf = null
    }
    function toggle() {
      if (!active()) stop()
      else {
        paint()
        schedule()
      }
    }
    function resize() {
      w = Math.max(60, el.clientWidth)
      h = Math.max(60, el.clientHeight)
      const ratio = Math.min(2, window.devicePixelRatio || 1)
      el.width = Math.round(w * ratio)
      el.height = Math.round(h * ratio)
      c.setTransform(ratio, 0, 0, ratio, 0, 0)
      scene = layout(graph, w, h)
      held = hover = undefined
      settled = false
      frames = 0
      paint()
      schedule()
    }
    function point(e: PointerEvent) {
      const bounds = el.getBoundingClientRect()
      return {
        x: ((e.clientX - bounds.left) * w) / bounds.width,
        y: ((e.clientY - bounds.top) * h) / bounds.height,
      }
    }
    function hit(e: PointerEvent) {
      const p = point(e)
      return scene.nodes.find((n) => Math.hypot(n.x - p.x, n.y - p.y) < n.r + 8)
    }
    function down(e: PointerEvent) {
      if (!e.isPrimary || e.button !== 0) return
      held = hit(e)
      hover = held
      live.current.select(held?.ip ?? '')
      if (held) el.setPointerCapture(e.pointerId)
      paint()
    }
    function move(e: PointerEvent) {
      if (held && el.hasPointerCapture(e.pointerId)) {
        const p = point(e),
          margin = held.r + 5
        held.x = clamp(p.x, margin, w - margin)
        held.y = clamp(p.y, margin, h - margin)
        held.vx = held.vy = 0
        frames = 0
        settled = false
        schedule()
        paint()
      } else {
        const n = hit(e)
        if (n !== hover) {
          hover = n
          el.style.cursor = n ? 'grab' : 'default'
          paint()
        }
      }
    }
    function release() {
      if (!held) return
      held = undefined
      hover = undefined
      frames = 0
      settled = false
      schedule()
    }
    function leave() {
      if (!held) {
        hover = undefined
        paint()
      }
    }
    const resizeObserver = new ResizeObserver(resize)
    const viewObserver = new IntersectionObserver(([entry]) => {
      visible = entry.isIntersecting
      toggle()
    })
    resizeObserver.observe(el)
    viewObserver.observe(el)
    document.addEventListener('visibilitychange', toggle)
    el.addEventListener('pointerdown', down)
    el.addEventListener('pointermove', move)
    el.addEventListener('lostpointercapture', release)
    el.addEventListener('pointerleave', leave)
    resize()
    return () => {
      stop()
      redraw.current = () => {}
      resizeObserver.disconnect()
      viewObserver.disconnect()
      document.removeEventListener('visibilitychange', toggle)
      el.removeEventListener('pointerdown', down)
      el.removeEventListener('pointermove', move)
      el.removeEventListener('lostpointercapture', release)
      el.removeEventListener('pointerleave', leave)
    }
  }, [graph, revision])
  const selectedNode = graph.nodes.find((n) => n.ip === selected)
  const hosts = [...graph.nodes]
    .sort((a, b) => b.alertCount - a.alertCount || b.packets - a.packets)
    .slice(0, limit)
  return (
    <section className="panel topology">
      <div className="head">
        <h2>
          통신 토폴로지 <small>{graph.nodes.length} 호스트</small>
        </h2>
        <div className="row">
          <select aria-label="호스트 선택" value={selected} onChange={(e) => select(e.target.value)}>
            <option value="">호스트 선택</option>
            {hosts.map((n) => (
              <option key={n.id}>{n.ip}</option>
            ))}
          </select>
          <button aria-label="그래프 재배치" title="그래프 재배치" onClick={() => reset(revision + 1)}>
            <RefreshCcw />
          </button>
        </div>
      </div>
      <div className="graph">
        <canvas aria-label="통신 토폴로지" ref={canvas} />
        {!graph.nodes.length && <p className="overlay">표시할 연결이 없습니다.</p>}
      </div>
      {selectedNode ? (
        <div className="host">
          <code>{selectedNode.ip}</code>
          <span>
            송신 {bytes(selectedNode.bytesOut)} · 수신 {bytes(selectedNode.bytesIn)} · 경보{' '}
            {selectedNode.alertCount}
          </span>
          <button onClick={() => apply('ip.addr == ' + selectedNode.ip)}>
            <Crosshair />이 호스트만
          </button>
        </div>
      ) : (
        <div className="legend">
          {['TCP', 'DNS', 'TLS', 'HTTP', 'ARP'].map((p) => (
            <span key={p} style={{ color: color(p) }}>
              {p === 'DNS' ? 'UDP / DNS' : p === 'ARP' ? 'ARP / 경보' : p}
            </span>
          ))}
          <small>
            {graph.nodes.length > limit || graph.edges.length > maxEdges
              ? '주요 ' + limit + '호스트 · 최대 ' + maxEdges + '개 연결'
              : '노드를 누르거나 끌어 보세요.'}
          </small>
        </div>
      )}
    </section>
  )
}
