import { afterEach, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import App from '../App'
import FilterBar from '../components/FilterBar'
import HexAsciiInspector, { splitHex } from '../components/HexAsciiInspector'
import TopologyCanvas from '../components/TopologyCanvas'
import PacketTable from '../components/PacketTable'
import TcpFollowModal from '../components/TcpFollowModal'
import { layout, step } from '../physics'
import type { PacketRow } from '../types/packet'
import { verifyCapture } from '../api/client'

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})
const reply = (data: unknown, status = 200) => new Response(JSON.stringify(data), { status })
const row: PacketRow = {
  id: 2,
  frame_no: 2,
  timestamp_sec: 0.012,
  length: 19,
  src_ip: '192.0.2.1',
  dst_ip: '192.0.2.2',
  src_port: 42522,
  dst_port: 443,
  protocol: 'TCP',
  tcp_flags: 'ACK',
  stream_key: 'tcp:1',
  info_summary: 'ACK',
}
const graph = {
  nodes: [1, 2].map((i) => ({
    id: '' + i,
    ip: '192.0.2.' + i,
    packets: i,
    bytesIn: 100,
    bytesOut: 100,
    alertCount: i - 1,
  })),
  edges: [{ source: '1', target: '2', protocol: 'TCP', packets: 1, bytes: 60, flagged: false }],
}
const noop = () => {}

it('필터 오류가 난 문자 위치를 표시하고 적용을 막는다', async () => {
  const apply = vi.fn()
  vi.stubGlobal(
    'fetch',
    vi.fn(async () =>
      reply({ error: { code: 'INVALID_FILTER', position: 4, message: '조건식이 필요합니다.' } }, 400),
    ),
  )
  render(<FilterBar value="" apply={apply} />)
  const input = screen.getByLabelText('BPF 필터')
  fireEvent.change(input, { target: { value: 'tcp ?' } })
  expect((await screen.findByRole('alert')).textContent).toContain('조건식이 필요합니다.')
  expect(screen.getByText('?').tagName).toBe('MARK')
  expect(input.getAttribute('aria-invalid')).toBe('true')
  fireEvent.submit(input.closest('form')!)
  expect(apply).not.toHaveBeenCalled()
})
it('검증을 통과한 BPF 식만 적용한다', async () => {
  const apply = vi.fn()
  const fetcher = vi.fn(async () => reply({ valid: true }))
  vi.stubGlobal('fetch', fetcher)
  render(<FilterBar value="" apply={apply} />)
  fireEvent.change(screen.getByLabelText('BPF 필터'), { target: { value: 'dns or arp' } })
  const run = screen.getByRole('button', { name: '적용' })
  await waitFor(() => expect(run.getAttribute('aria-busy')).toBe('false'))
  expect(run.hasAttribute('disabled')).toBe(false)
  fireEvent.click(run)
  expect(apply).toHaveBeenCalledWith('dns or arp')
  expect(fetcher).toHaveBeenCalledWith('/api/filters/validate?filter=dns%20or%20arp', expect.anything())
})
it('16바이트 단위의 오프셋 및 ASCII에서 제어 문자를 숨긴다', () => {
  const raw = '41424300'.repeat(4) + '41ff42'
  const detail = { packet: row, layers: { transport: 'TCP' }, raw_hex: raw }
  expect(splitHex(raw)[1]).toMatchObject({ offset: '0010', ascii: 'A.B' })
  render(<HexAsciiInspector detail={detail} follow={noop} />)
  expect(screen.getByText('0000')).toBeTruthy()
  expect(screen.getByText('0010')).toBeTruthy()
  expect(screen.getByText('ABC.ABC.ABC.ABC.')).toBeTruthy()
})
it('토폴로지 캔버스와 키보드용 호스트 선택기를 제공한다', () => {
  vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockImplementation(() => null)
  const select = vi.fn()
  render(<TopologyCanvas graph={graph} selected="" select={select} apply={noop} />)
  expect(screen.getByLabelText('통신 토폴로지').tagName).toBe('CANVAS')
  fireEvent.change(screen.getByLabelText('호스트 선택'), { target: { value: '192.0.2.2' } })
  expect(select).toHaveBeenCalledWith('192.0.2.2')
})
it('물리 모델이 수렴하고 드래그 중인 호스트를 유지한다', () => {
  const scene = layout(graph, 720, 300)
  const fixed = scene.nodes[0]
  const x = fixed.x,
    y = fixed.y
  step(scene, 720, 300, fixed)
  expect([fixed.x, fixed.y]).toEqual([x, y])
  let speed = Infinity
  for (let i = 0; i < 300 && speed >= 0.25; i++) speed = step(scene, 720, 300)
  expect(speed).toBeLessThan(0.25)
  expect(scene.nodes.every((n) => n.x >= 0 && n.x < 720 && n.y >= 0 && n.y < 300)).toBe(true)
})
it('5만 패킷을 모두 DOM에 만들지 않고 스크롤 위치의 행만 가져온다', async () => {
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string) => {
      const off = Number(new URL(url, 'http://localhost').searchParams.get('offset'))
      return reply({
        total: 50000,
        items: Array.from({ length: 250 }, (_, i) => ({ ...row, frame_no: off + i + 1 })),
      })
    }),
  )
  render(<PacketTable capture={1} filter="" select={noop} />)
  expect(await screen.findByText('1')).toBeTruthy()
  const viewport = screen.getByLabelText('패킷 목록')
  fireEvent.scroll(viewport, { target: { scrollTop: 32000 } })
  expect(await screen.findByText('1001')).toBeTruthy()
  expect(screen.getAllByRole('row').length).toBeLessThan(80)
})
it('스트림 방향별로 데이터를 분리하고 수신 문자열을 HTML로 실행하지 않는다', async () => {
  vi.stubGlobal(
    'fetch',
    vi.fn(async () =>
      reply({
        stream_key: 'tcp:1',
        segments: [
          { direction: 'C2S', text: '<b>sample</b>', hex: 'ff' },
          { direction: 'S2C', text: 'reply', hex: '00' },
        ],
      }),
    ),
  )
  render(<TcpFollowModal capture={1} stream="tcp:1" close={noop} />)
  expect((await screen.findByText('<b>sample</b>')).tagName).toBe('PRE')
  fireEvent.change(screen.getByLabelText('스트림 방향'), { target: { value: 'S2C' } })
  expect(screen.queryByText('<b>sample</b>')).toBeNull()
  expect(screen.getByText('reply')).toBeTruthy()
})
it('빈 캡처 목록에서 가져오기를 안내한다', async () => {
  vi.stubGlobal(
    'fetch',
    vi.fn(async () => reply({ items: [] })),
  )
  render(<App />)
  expect(await screen.findByText('분석할 캡처가 없습니다.')).toBeTruthy()
})
it('20 MB를 넘기거나 확장자가 다른 업로드는 읽지 않는다', async () => {
  await expect(
    verifyCapture({ name: 'large.pcap', size: 20 * 1024 * 1024 + 1 } as File),
  ).rejects.toThrow(/20 MB/)
  await expect(verifyCapture(new File(['abc'], 'not.txt'))).rejects.toThrow(/PCAP/)
})

it('검증 대기 중에 Enter를 누르면 검증 성공 후 한 번만 적용한다', async () => {
  const apply = vi.fn()
  vi.stubGlobal(
    'fetch',
    vi.fn(async () => reply({ valid: true })),
  )
  render(<FilterBar value="" apply={apply} />)
  const input = screen.getByLabelText('BPF 필터')
  fireEvent.change(input, { target: { value: 'udp' } })
  fireEvent.submit(input.closest('form')!)
  expect(apply).not.toHaveBeenCalled()
  await waitFor(() => expect(apply).toHaveBeenCalledWith('udp'))
  expect(apply).toHaveBeenCalledTimes(1)
})
it('큰 TCP 스트림을 나누어 표시하고 다음 페이지 16진 오프셋을 이어 간다', async () => {
  vi.stubGlobal(
    'fetch',
    vi.fn(async () =>
      reply({
        segments: [{ direction: 'S2C', text: 'A'.repeat(4096) + 'B', hex: '41'.repeat(4096) + '42' }],
      }),
    ),
  )
  render(<TcpFollowModal capture={2} stream="tcp-4" close={noop} />)
  fireEvent.click(screen.getByRole('button', { name: 'Hex' }))
  fireEvent.click(await screen.findByRole('button', { name: '다음' }))
  expect(screen.getByText('1000 42')).toBeTruthy()
})
it('토폴로지가 화면 밖으로 나가면 그리기를 중단하고 다시 들어오면 재개한다', () => {
  const canvasContext = new Proxy(
    { measureText: () => ({ width: 35 }) },
    { get: (target, key) => Reflect.get(target, key) ?? noop, set: () => true },
  )
  vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockImplementation(
    () => canvasContext as unknown as CanvasRenderingContext2D,
  )
  vi.spyOn(document, 'hidden', 'get').mockReturnValue(false)
  const request = vi.fn(() => 18)
  const cancel = vi.fn()
  let visibility: (v: { isIntersecting: boolean }[]) => void = noop
  vi.stubGlobal('requestAnimationFrame', request)
  vi.stubGlobal('cancelAnimationFrame', cancel)
  vi.stubGlobal(
    'ResizeObserver',
    class {
      observe = noop
      disconnect = noop
    },
  )
  vi.stubGlobal(
    'IntersectionObserver',
    class {
      constructor(cb: typeof visibility) {
        visibility = cb
      }
      observe = noop
      disconnect = noop
    },
  )
  const { unmount } = render(<TopologyCanvas graph={graph} selected="" select={noop} apply={noop} />)
  expect(request).toHaveBeenCalledTimes(1)
  visibility([{ isIntersecting: false }])
  expect(cancel).toHaveBeenCalledWith(18)
  visibility([{ isIntersecting: true }])
  expect(request).toHaveBeenCalledTimes(2)
  unmount()
  expect(cancel).toHaveBeenCalledTimes(2)
})
