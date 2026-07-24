// validate.ts — client-side field validation for the onboarding wizard. These
// mirror the server's checks so the operator sees an inline error before a round
// trip. Each validator returns an error message string, or null when the value
// is acceptable.

const MANAGER_SCHEMES = new Set(['http:', 'https:', 'ws:', 'wss:'])

/**
 * Validate the manager URL field. It must be a non-empty absolute URL with a
 * host and an http(s)/ws(s) scheme (the URL doubles as the ws(s) tunnel dial URL
 * and the base for the manager REST endpoint, so all four schemes are allowed).
 */
export function validateManagerUrl(raw: string): string | null {
  const v = raw.trim()
  if (!v) {
    return 'Manager URL is required'
  }
  let u: URL
  try {
    u = new URL(v)
  } catch {
    return 'Enter a valid URL, e.g. wss://manager.example.com/agent'
  }
  if (!MANAGER_SCHEMES.has(u.protocol)) {
    return 'Manager URL must be an http(s) or ws(s) URL'
  }
  if (!u.host) {
    return 'Manager URL must include a host'
  }
  return null
}

/** Validate the API key field (step 2, "Sign in with API key"). */
export function validateApiKey(raw: string): string | null {
  return raw.trim() ? null : 'API key is required'
}

/** Validate the agent token field (step 2, "I already have an agent token"). */
export function validateHostToken(raw: string): string | null {
  return raw.trim() ? null : 'Agent token is required'
}

/**
 * Validate the optional wisp URL field (Advanced). It is optional, but when the
 * operator overrides the default it must be a valid http(s) URL with a host.
 */
export function validateWispUrl(raw: string): string | null {
  const v = raw.trim()
  if (!v) {
    return null
  }
  let u: URL
  try {
    u = new URL(v)
  } catch {
    return 'Enter a valid URL, e.g. http://127.0.0.1:8080'
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    return 'wisp URL must be an http(s) URL'
  }
  if (!u.host) {
    return 'wisp URL must include a host'
  }
  return null
}
