import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  checkManager,
  connectHost,
  managerHttpBase,
  postConfig,
} from './api'
import {
  validateApiKey,
  validateHostToken,
  validateManagerUrl,
  validateWispUrl,
} from './validate'

const BASE = 'http://127.0.0.1:4600/tok/api'

// A minimal Response stand-in for the fetch mock.
function jsonResponse(body: unknown, ok = true, status = 200): Response {
  return {
    ok,
    status,
    json: async () => body,
  } as unknown as Response
}

afterEach(() => {
  vi.restoreAllMocks()
})

// --- field validation ---------------------------------------------------------
describe('field validation', () => {
  it('rejects an empty manager URL', () => {
    expect(validateManagerUrl('')).toMatch(/required/i)
    expect(validateManagerUrl('   ')).toMatch(/required/i)
  })

  it('rejects a non-URL and a bad scheme', () => {
    expect(validateManagerUrl('not a url')).toBeTruthy()
    expect(validateManagerUrl('ftp://host/x')).toMatch(/http\(s\) or ws\(s\)/i)
  })

  it('accepts ws(s) and http(s) manager URLs', () => {
    expect(validateManagerUrl('wss://manager.example.com/agent')).toBeNull()
    expect(validateManagerUrl('https://manager.example.com')).toBeNull()
    expect(validateManagerUrl('  ws://localhost:9000/agent  ')).toBeNull()
  })

  it('requires an API key only in the API-key branch', () => {
    expect(validateApiKey('')).toBeTruthy()
    expect(validateApiKey('sk-abc')).toBeNull()
  })

  it('requires an agent token only in the token branch', () => {
    expect(validateHostToken('')).toBeTruthy()
    expect(validateHostToken('tok-123')).toBeNull()
  })

  it('treats the wisp URL as optional but validates overrides', () => {
    expect(validateWispUrl('')).toBeNull()
    expect(validateWispUrl('http://127.0.0.1:8080')).toBeNull()
    expect(validateWispUrl('wss://x/y')).toMatch(/http\(s\)/i)
    expect(validateWispUrl('nope')).toBeTruthy()
  })
})

// --- register-vs-token branch -------------------------------------------------
describe('connectHost register-vs-token branch', () => {
  it('POSTs /register with the API key + name/label when method is apiKey', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(jsonResponse({ hostId: 'host-42' }))

    const result = await connectHost(
      { method: 'apiKey', apiKey: 'sk-1', name: 'lab-box', label: 'ci' },
      BASE,
    )

    expect(result).toEqual({ hostId: 'host-42' })
    expect(fetchMock).toHaveBeenCalledTimes(1)
    const [url, init] = fetchMock.mock.calls[0]
    expect(url).toBe(`${BASE}/register`)
    expect(init?.method).toBe('POST')
    expect(JSON.parse(String(init?.body))).toEqual({
      apiKey: 'sk-1',
      name: 'lab-box',
      label: 'ci',
    })
  })

  it('POSTs /token (never /register) when method is token', async () => {
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(jsonResponse({ hasHostToken: true }))

    const result = await connectHost(
      { method: 'token', hostToken: 'agent-token-xyz' },
      BASE,
    )

    expect(result).toBeNull()
    expect(fetchMock).toHaveBeenCalledTimes(1)
    const [url, init] = fetchMock.mock.calls[0]
    expect(url).toBe(`${BASE}/token`)
    expect(JSON.parse(String(init?.body))).toEqual({ hostToken: 'agent-token-xyz' })
  })
})

// --- inline error display -----------------------------------------------------
describe('inline error surfacing', () => {
  it('throws the manager error message from a failed register', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      jsonResponse({ error: 'manager: register host: http 401: bad api key' }, false, 502),
    )

    await expect(
      connectHost({ method: 'apiKey', apiKey: 'wrong' }, BASE),
    ).rejects.toThrow('manager: register host: http 401: bad api key')
  })

  it('falls back to the status code when the body has no error field', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      jsonResponse({}, false, 500),
    )

    await expect(postConfig({ managerUrl: 'x' }, BASE)).rejects.toThrow(/HTTP 500/)
  })
})

// --- manager reachability check ----------------------------------------------
describe('checkManager', () => {
  it('maps ws(s) to http(s) for the probe base', () => {
    expect(managerHttpBase('wss://manager.example.com/agent')).toBe(
      'https://manager.example.com',
    )
    expect(managerHttpBase('ws://localhost:9000/agent')).toBe(
      'http://localhost:9000',
    )
  })

  it('reports reachable when the fetch resolves', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(jsonResponse({}))
    await expect(checkManager('wss://ok.example.com/agent')).resolves.toEqual({
      reachable: true,
    })
  })

  it('reports unreachable when the fetch rejects', async () => {
    vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('network down'))
    const r = await checkManager('wss://down.example.com/agent')
    expect(r.reachable).toBe(false)
    expect(r.error).toBe('network down')
  })

  it('reports unreachable (not throwing) on a malformed URL', async () => {
    const r = await checkManager('::::not a url')
    expect(r.reachable).toBe(false)
    expect(r.error).toBeTruthy()
  })
})
