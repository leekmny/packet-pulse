export type HuntingCategory =
  | 'Network Reconnaissance & L2 Anomalies'
  | 'Covert Channels & Periodic Signaling'
  | 'Cleartext Exposure & Volume Exfiltration'

export interface PacketRow {
  id: number
  frame_no: number
  timestamp_sec: number
  length: number
  src_ip: string | null
  dst_ip: string | null
  protocol: string
  src_port: number | null
  dst_port: number | null
  tcp_flags: string | null
  stream_key: string | null
  info_summary: string
}

export interface TopologyNode {
  id: string
  ip: string
  packets: number
  bytesOut: number
  bytesIn: number
  alertCount: number
}

export interface TopologyEdge {
  source: string
  target: string
  protocol: string
  packets: number
  bytes: number
  flagged: boolean
}
