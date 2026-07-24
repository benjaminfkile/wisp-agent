// api.ts — talk to the agent's loopback control API.
//
// The control server mounts every /api route under a random URL-path token
// (http://127.0.0.1:<port>/<token>/api/...) and serves this panel from the same
// prefix (http://127.0.0.1:<port>/<token>/). We therefore never hardcode the
// base: it is derived from the current document URL so the token prefix flows
// through automatically.

/** The connection lifecycle reported by GET /api/status (agent.State). */
export type ConnectionStatus =
  | 'disconnected'
  | 'connecting'
  | 'online'
  | 'error'

export interface Connection {
  status: ConnectionStatus
  lastError?: string
  sessionId?: string
  since: string
}

export interface WispStatus {
  url: string
  reachable: boolean
  error?: string
}

export interface Status {
  connection: Connection
  managerUrl: string
  hostName: string
  hostId: string
  wisp: WispStatus
}

/**
 * Derive the /api base URL from the document location. The panel is served at
 * `<origin>/<token>/` (or `<origin>/<token>/index.html`), so the API lives at
 * `<origin>/<token>/api`. We keep everything up to and including the last path
 * separator (the document's directory) and append `api`, which preserves the
 * random token prefix without hardcoding it.
 */
export function deriveApiBase(href: string): string {
  const url = new URL(href)
  // Directory of the current document: drop the trailing filename segment while
  // keeping the trailing slash (a path that already ends in "/" is unchanged).
  const dir = url.pathname.replace(/[^/]*$/, '')
  return `${url.origin}${dir}api`
}

function apiBase(): string {
  return deriveApiBase(window.location.href)
}

/** Fetch GET /api/status. Throws on a non-2xx response. */
export async function fetchStatus(base: string = apiBase()): Promise<Status> {
  const res = await fetch(`${base}/status`, {
    headers: { Accept: 'application/json' },
  })
  if (!res.ok) {
    throw new Error(`GET /api/status failed: ${res.status}`)
  }
  return (await res.json()) as Status
}
