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

/**
 * The secret-free config projection from GET /api/config. Tokens are never
 * echoed — only booleans report whether each secret is set. `hasHostToken` is
 * the signal the onboarding wizard gates on: a false value means the agent is
 * unconfigured and the wizard should run.
 */
export interface Config {
  managerUrl: string
  wispUrl: string
  hostName: string
  controlPort: number
  hasHostToken: boolean
  hasWispToken: boolean
}

/** The POST /api/config patch body. Every field is optional (patch semantics). */
export interface ConfigPatch {
  managerUrl?: string
  wispUrl?: string
  wispToken?: string
  hostName?: string
}

/** The POST /api/register request body (self-registration via an API key). */
export interface RegisterRequest {
  apiKey: string
  name?: string
  label?: string
}

/** The POST /api/register success body: only the created host id (never a token). */
export interface RegisterResult {
  hostId: string
}

/**
 * Extract the human-readable message from a failed control-API response. The
 * server answers errors as `{"error": "..."}`; fall back to the status code when
 * the body is missing or malformed. This is what the wizard renders inline.
 */
async function errorMessage(res: Response): Promise<string> {
  try {
    const body = (await res.json()) as { error?: unknown }
    if (body && typeof body.error === 'string' && body.error) {
      return body.error
    }
  } catch {
    // Non-JSON or empty body — fall through to the generic message.
  }
  return `request failed (HTTP ${res.status})`
}

/** Fetch JSON, throwing an Error carrying the server's inline message on non-2xx. */
async function requestJSON<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    ...init,
    headers: { Accept: 'application/json', ...(init?.headers ?? {}) },
  })
  if (!res.ok) {
    throw new Error(await errorMessage(res))
  }
  return (await res.json()) as T
}

const JSON_POST = {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
} as const

/** Fetch GET /api/status. Throws on a non-2xx response. */
export async function fetchStatus(base: string = apiBase()): Promise<Status> {
  return requestJSON<Status>(`${base}/status`)
}

/** Fetch GET /api/config (secret-free projection). */
export async function fetchConfig(base: string = apiBase()): Promise<Config> {
  return requestJSON<Config>(`${base}/config`)
}

/** Persist a config patch via POST /api/config; returns the updated projection. */
export async function postConfig(
  patch: ConfigPatch,
  base: string = apiBase(),
): Promise<Config> {
  return requestJSON<Config>(`${base}/config`, {
    ...JSON_POST,
    body: JSON.stringify(patch),
  })
}

/**
 * Self-register this host via POST /api/register. The agent calls the manager
 * with the API key and stores the minted agent token; the response carries only
 * the created host id.
 */
export async function registerHost(
  req: RegisterRequest,
  base: string = apiBase(),
): Promise<RegisterResult> {
  return requestJSON<RegisterResult>(`${base}/register`, {
    ...JSON_POST,
    body: JSON.stringify({
      apiKey: req.apiKey,
      name: req.name ?? '',
      label: req.label ?? '',
    }),
  })
}

/** Store a pasted agent token via POST /api/token; returns the config projection. */
export async function submitToken(
  hostToken: string,
  base: string = apiBase(),
): Promise<Config> {
  return requestJSON<Config>(`${base}/token`, {
    ...JSON_POST,
    body: JSON.stringify({ hostToken }),
  })
}

/** Start the tunnel connection via POST /api/connect; returns the new state. */
export async function connect(base: string = apiBase()): Promise<Connection> {
  return requestJSON<Connection>(`${base}/connect`, { ...JSON_POST })
}

/** The two ways step 2 of the wizard connects a host. */
export type ConnectMethod = 'apiKey' | 'token'

/** The step-2 form inputs, tagged by the selected method. */
export interface ConnectHostInput {
  method: ConnectMethod
  apiKey?: string
  name?: string
  label?: string
  hostToken?: string
}

/**
 * Connect this host using the method the operator chose in step 2: either
 * self-register with an API key (POST /api/register, returning the new host id)
 * or store a pasted agent token (POST /api/token). This is the single branch the
 * wizard drives; keeping it here makes the register-vs-token choice unit-testable.
 */
export async function connectHost(
  input: ConnectHostInput,
  base: string = apiBase(),
): Promise<RegisterResult | null> {
  if (input.method === 'apiKey') {
    return registerHost(
      { apiKey: input.apiKey ?? '', name: input.name, label: input.label },
      base,
    )
  }
  await submitToken(input.hostToken ?? '', base)
  return null
}

/**
 * Map a manager URL to its HTTP base for a reachability probe. The manager URL
 * may be given as an ws(s) tunnel URL or an http(s) base; ws→http and wss→https,
 * and any path/query/fragment is dropped (mirrors the Go manager.RESTBase rules).
 * Throws when the URL is malformed or carries an unsupported scheme.
 */
export function managerHttpBase(managerUrl: string): string {
  const u = new URL(managerUrl.trim())
  const scheme = {
    'http:': 'http:',
    'https:': 'https:',
    'ws:': 'http:',
    'wss:': 'https:',
  }[u.protocol]
  if (!scheme) {
    throw new Error('manager URL must be an http(s) or ws(s) URL')
  }
  if (!u.host) {
    throw new Error('manager URL must include a host')
  }
  return `${scheme}//${u.host}`
}

/** The result of the wizard's manager reachability "Check". */
export interface ManagerCheck {
  reachable: boolean
  error?: string
}

/**
 * Ping the manager from the browser to report reachable / unreachable. We issue
 * a no-cors GET at the manager's HTTP base: a resolved fetch (even an opaque
 * cross-origin response) means the server answered, while a rejected fetch means
 * the host could not be reached. An unparseable URL is reported, not thrown.
 */
export async function checkManager(managerUrl: string): Promise<ManagerCheck> {
  let base: string
  try {
    base = managerHttpBase(managerUrl)
  } catch (e) {
    return { reachable: false, error: e instanceof Error ? e.message : String(e) }
  }
  try {
    await fetch(base, { mode: 'no-cors' })
    return { reachable: true }
  } catch (e) {
    return {
      reachable: false,
      error: e instanceof Error ? e.message : 'manager unreachable',
    }
  }
}
