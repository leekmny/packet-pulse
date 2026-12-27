import type { PacketRow, TopologyNode, TopologyEdge, HuntingCategory } from '../types/packet'

export interface Capture {
  id: number
  filename: string
  file_format: string
  packet_count: number
  total_bytes: number
  duration_sec: number
  finding_count: number
  warning_count: number
  warnings: string[]
  is_seed: boolean
}
export interface Graph {
  nodes: TopologyNode[]
  edges: TopologyEdge[]
}
export interface Finding {
  id: number
  detector_id: string
  severity: string
  score: number
  src_ip: string | null
  dst_ip: string | null
  summary: string
  category: HuntingCategory
  metrics: Record<string, unknown>
}
export interface Frame {
  packet: PacketRow
  layers: Record<string, unknown>
  raw_hex: string
}
export interface Segment {
  direction: 'C2S' | 'S2C'
  text: string
  hex: string
}
export interface Page {
  total: number
  items: PacketRow[]
}
export const bytes = (n: number) =>
  n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KiB' : (n / 1048576).toFixed(1) + ' MiB'
export function safe(s: string) {
  return s.replace(
    /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\u061c\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/g,
    (c) => '[U+' + c.charCodeAt(0).toString(16).padStart(4, '0').toUpperCase() + ']',
  )
}
export const message = (e: unknown) =>
  e instanceof Error ? safe(e.message) : '분석 요청에 실패했습니다.'
export class RequestError extends Error {
  constructor(
    message: string,
    readonly position?: number,
  ) {
    super(message)
  }
}

async function request<T>(path: string, s?: AbortSignal, body?: FormData): Promise<T> {
  const timeout = AbortSignal.timeout(body ? 120000 : 30000)
  const res = await fetch('/api/' + path, {
    signal: s ? AbortSignal.any([s, timeout]) : timeout,
    ...(body ? { method: 'POST', body } : {}),
  }).catch(() => {
    throw new RequestError(
      timeout.aborted ? '응답 시간이 초과되었습니다.' : '분석 서버에 연결할 수 없습니다.',
    )
  })
  const data = await res.json().catch(() => null)
  if (!res.ok || !data)
    throw new RequestError(
      data?.error?.message || '서버 응답을 확인하세요. HTTP ' + res.status,
      data?.error?.position,
    )
  return data
}
export async function verifyCapture(file: File) {
  if (!/\.pcap(?:ng)?$/i.test(file.name)) throw new Error('PCAP 또는 PCAPNG 파일을 선택하세요.')
  if (file.size > 20 * 1024 * 1024) throw new Error('20 MB 이하 파일만 열 수 있습니다.')
  if (file.size < 4) throw new Error('캡처 헤더가 비어 있거나 잘렸습니다.')
  const magic = new DataView(await file.slice(0, 4).arrayBuffer()).getUint32(0)
  const allowed = /\.pcapng$/i.test(file.name)
    ? [0x0a0d0d0a]
    : [0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1]
  if (!allowed.includes(magic)) throw new Error('파일 확장자와 캡처 형식이 일치하지 않습니다.')
}
export const api = {
  captures: (s?: AbortSignal) => request<{ items: Capture[] }>('captures', s),
  upload: async (file: File) => {
    await verifyCapture(file)
    const body = new FormData()
    body.set('file', file)
    return request<{ capture_id: number }>('captures/upload', undefined, body)
  },
  validate: (query: string, s: AbortSignal) =>
    request<{ valid: boolean }>('filters/validate?filter=' + encodeURIComponent(query), s),
  topology: (id: number, query: string, s: AbortSignal) =>
    request<Graph>(
      'captures/' + id + '/topology' + (query ? '?filter=' + encodeURIComponent(query) : ''),
      s,
    ),
  findings: (id: number, s: AbortSignal) =>
    request<{ items: Finding[] }>('captures/' + id + '/findings', s),
  packets: (id: number, query: string, offset: number, s: AbortSignal) =>
    request<Page>(
      'captures/' +
        id +
        '/packets?filter=' +
        encodeURIComponent(query) +
        '&offset=' +
        offset +
        '&limit=250',
      s,
    ),
  frame: (id: number, frame: number, s: AbortSignal) =>
    request<Frame>('captures/' + id + '/packets/' + frame, s),
  stream: (id: number, key: string, s: AbortSignal) =>
    request<{ segments: Segment[] }>('captures/' + id + '/streams/' + encodeURIComponent(key), s),
}
export function color(protocol: string) {
  switch (protocol.toUpperCase()) {
    case 'TCP':
      return '#38BDF8'
    case 'TLS':
      return '#34D399'
    case 'UDP':
    case 'DNS':
      return '#A78BFA'
    case 'ARP':
      return '#F43F5E'
    case 'HTTP':
      return '#F59E0B'
    default:
      return '#94a3b8'
  }
}
