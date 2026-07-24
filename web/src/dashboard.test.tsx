import { renderToStaticMarkup } from 'react-dom/server'
import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  connect,
  deregister,
  disconnect,
  fetchHost,
  fetchLeases,
  postConfig,
  stopAllLeases,
  stopLease,
  type LeaseInfo,
  type Status,
} from './api'
import { formatDuration, ttlRemaining } from './format'
import { LeaseList, StatusHeader, connectionLabel } from './Dashboard'

const BASE = 'http://127.0.0.1:4600/tok/api'

function jsonResponse(body: unknown, ok = true, status = 200): Response {
  return { ok, status, json: async () => body } as unknown as Response
}

function status(overrides: Partial<Status['connection']> = {}): Status {
  return {
    connection: { status: 'online', since: '2026-07-24T00:00:00Z', ...overrides },
    managerUrl: 'wss://manager.example.com/agent',
    hostName: 'lab-box',
    hostId: 'host-1',
    wisp: { url: 'http://127.0.0.1:8080', reachable: true },
  }
}

afterEach(() => {
  vi.restoreAllMocks()
})

// --- status header renders -----------------------------------------------------
describe('status header', () => {
  it('maps each connection status to an operator label', () => {
    expect(connectionLabel('online').label).toBe('Online')
    expect(connectionLabel('connecting').label).toBe('Connecting')
    expect(connectionLabel('error').label).toBe('Error')
    expect(connectionLabel('disconnected').label).toBe('Paused')
  })

  it('renders the status label, host name, and manager', () => {
    const html = renderToStaticMarkup(<StatusHeader status={status()} />)
    expect(html).toContain('Online')
    expect(html).toContain('lab-box')
    expect(html).toContain('manager.example.com')
  })

  it('shows Paused when disconnected', () => {
    const html = renderToStaticMarkup(
      <StatusHeader status={status({ status: 'disconnected' })} />,
    )
    expect(html).toContain('Paused')
  })
})

// --- lease list renders --------------------------------------------------------
describe('lease list', () => {
  const leases: LeaseInfo[] = [
    {
      leaseId: 'lease-a',
      wispContractId: 'c-a',
      image: 'ubuntu:22.04',
      isolation: 'vm',
      startedAt: '2026-07-24T00:00:00Z',
      expiresAt: '2026-07-24T01:00:00Z',
    },
  ]

  it('renders one row per lease with image and isolation', () => {
    const now = Date.parse('2026-07-24T00:30:00Z')
    const html = renderToStaticMarkup(<LeaseList leases={leases} now={now} />)
    expect(html).toContain('ubuntu:22.04')
    expect(html).toContain('vm')
    // 30 minutes of the one-hour TTL remain.
    expect(html).toContain('30m')
  })

  it('shows the empty message when no one is using the machine', () => {
    const html = renderToStaticMarkup(<LeaseList leases={[]} now={0} />)
    expect(html).toContain('No one is using your machine right now.')
  })

  it('renders a Stop button per lease when onStop is provided', () => {
    const html = renderToStaticMarkup(
      <LeaseList leases={leases} now={0} onStop={() => {}} />,
    )
    expect(html).toContain('Stop')
  })
})

// --- TTL formatting ------------------------------------------------------------
describe('ttl formatting', () => {
  it('formats compact durations', () => {
    expect(formatDuration(9)).toBe('9s')
    expect(formatDuration(75)).toBe('1m 15s')
    expect(formatDuration(3 * 3600 + 5 * 60)).toBe('3h 5m')
  })

  it('reports no-expiry, expired, and remaining correctly', () => {
    expect(ttlRemaining('0001-01-01T00:00:00Z', Date.now())).toBe('no expiry')
    const exp = '2026-07-24T01:00:00Z'
    expect(ttlRemaining(exp, Date.parse('2026-07-24T02:00:00Z'))).toBe('expired')
    expect(ttlRemaining(exp, Date.parse('2026-07-24T00:45:00Z'))).toBe('15m 0s')
  })
})

// --- on/off toggle calls the API ----------------------------------------------
describe('connection toggle endpoints', () => {
  it('POSTs /connect to turn on', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(jsonResponse({ status: 'connecting', since: 'x' }))
    await connect(BASE)
    const [url, init] = fetchMock.mock.calls[0]
    expect(url).toBe(`${BASE}/connect`)
    expect(init?.method).toBe('POST')
  })

  it('POSTs /disconnect to turn off', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(jsonResponse({ status: 'disconnected', since: 'x' }))
    await disconnect(BASE)
    const [url, init] = fetchMock.mock.calls[0]
    expect(url).toBe(`${BASE}/disconnect`)
    expect(init?.method).toBe('POST')
  })
})

// --- kill controls call the API -----------------------------------------------
describe('kill control endpoints', () => {
  it('POSTs /leases/{id}/stop for a single lease', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(jsonResponse({ leaseId: 'lease-a', status: 'stopped' }))
    const res = await stopLease('lease-a', BASE)
    expect(res).toEqual({ leaseId: 'lease-a', status: 'stopped' })
    const [url, init] = fetchMock.mock.calls[0]
    expect(url).toBe(`${BASE}/leases/lease-a/stop`)
    expect(init?.method).toBe('POST')
  })

  it('POSTs /leases/stop-all for stop-everything', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(jsonResponse({ stopped: 3 }))
    const res = await stopAllLeases(BASE)
    expect(res).toEqual({ stopped: 3 })
    expect(fetchMock.mock.calls[0][0]).toBe(`${BASE}/leases/stop-all`)
  })
})

// --- settings + lifecycle ------------------------------------------------------
describe('settings and lifecycle endpoints', () => {
  it('POSTs /config with the edited fields when saving settings', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(jsonResponse({ managerUrl: 'wss://m/x' }))
    await postConfig(
      { managerUrl: 'wss://m/x', wispUrl: 'http://127.0.0.1:8080', hostName: 'box' },
      BASE,
    )
    const [url, init] = fetchMock.mock.calls[0]
    expect(url).toBe(`${BASE}/config`)
    expect(init?.method).toBe('POST')
    expect(JSON.parse(String(init?.body))).toEqual({
      managerUrl: 'wss://m/x',
      wispUrl: 'http://127.0.0.1:8080',
      hostName: 'box',
    })
  })

  it('POSTs /deregister to sever the host', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(jsonResponse({ hasHostToken: false }))
    await deregister(BASE)
    expect(fetchMock.mock.calls[0][0]).toBe(`${BASE}/deregister`)
  })

  it('GETs /leases and /host', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(jsonResponse([]))
      .mockResolvedValueOnce(
        jsonResponse({
          hostName: 'box',
          hostId: 'host-1',
          containerOs: 'linux',
          isolationLevels: ['vm'],
          defaultIsolation: 'vm',
          images: ['ubuntu:22.04'],
          wisp: { url: 'http://127.0.0.1:8080', reachable: true },
        }),
      )
    expect(await fetchLeases(BASE)).toEqual([])
    const host = await fetchHost(BASE)
    expect(host.images).toEqual(['ubuntu:22.04'])
    expect(fetchMock.mock.calls[0][0]).toBe(`${BASE}/leases`)
    expect(fetchMock.mock.calls[1][0]).toBe(`${BASE}/host`)
  })
})
