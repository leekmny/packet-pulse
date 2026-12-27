import type { Graph } from './api/client'
import type { TopologyNode, TopologyEdge } from './types/packet'

const kRepel = 4800,
  kSpring = 0.045,
  restLength = 130,
  gravity = 0.015,
  damping = 0.86
export const threshold = 0.25,
  limit = 120,
  maxEdges = 360
export interface Body extends TopologyNode {
  x: number
  y: number
  vx: number
  vy: number
  r: number
}
export interface Scene {
  nodes: Body[]
  links: { source: Body; target: Body; edge: TopologyEdge }[]
}
export const clamp = (v: number, lo: number, hi: number) => Math.min(hi, Math.max(lo, v))

export function layout(graph: Graph, w: number, h: number): Scene {
  const sorted = [...graph.nodes]
    .sort((a, b) => b.alertCount - a.alertCount || b.packets - a.packets)
    .slice(0, limit)
  const nodes = sorted.map((n, i) => {
    const angle = i * 2.3999632297
    const t = Math.sqrt(i / Math.max(1, sorted.length - 1)) * 0.39
    return {
      ...n,
      x: w * (0.5 + Math.cos(angle) * t),
      y: h * (0.5 + Math.sin(angle) * t),
      vx: 0,
      vy: 0,
      r: clamp(5 + Math.log2(n.packets + 1), 6, 15),
    }
  })
  const byId = new Map(nodes.map((n) => [n.id, n]))
  const links: Scene['links'] = []
  for (const edge of [...graph.edges].sort(
    (a, b) => Number(b.flagged) - Number(a.flagged) || b.packets - a.packets,
  )) {
    const a = byId.get(edge.source),
      b = byId.get(edge.target)
    if (a && b && a !== b) links.push({ source: a, target: b, edge })
    if (links.length === maxEdges) break
  }
  return { nodes, links }
}
function pair(a: Body, b: Body, spring: boolean) {
  const dx = b.x - a.x,
    dy = b.y - a.y
  const dist = Math.max(1, Math.hypot(dx, dy))
  const force = spring ? kSpring * (dist - restLength) : -kRepel / (dist * dist)
  const fx = (force * (dx || dy ? dx : 1)) / dist,
    fy = (force * dy) / dist
  a.vx += fx
  a.vy += fy
  b.vx -= fx
  b.vy -= fy
}
export function step({ nodes, links }: Scene, width: number, height: number, held?: Body) {
  for (let i = 0; i < nodes.length; i++)
    for (let j = i + 1; j < nodes.length; j++) pair(nodes[i], nodes[j], false)
  for (const link of links) pair(link.source, link.target, true)
  let speed = 0
  for (const n of nodes) {
    if (n === held) {
      n.vx = 0
      n.vy = 0
      continue
    }
    n.vx = clamp((n.vx + (width / 2 - n.x) * gravity) * damping, -22, 22)
    n.vy = clamp((n.vy + (height / 2 - n.y) * gravity) * damping, -22, 22)
    const x = clamp(n.x + n.vx, n.r + 5, width - n.r - 5),
      y = clamp(n.y + n.vy, n.r + 5, height - n.r - 5)
    n.vx = x - n.x
    n.vy = y - n.y
    speed = Math.max(speed, Math.hypot(n.vx, n.vy))
    n.x = x
    n.y = y
  }
  return speed
}
