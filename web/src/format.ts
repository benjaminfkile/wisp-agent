// format.ts — small, pure formatting helpers for the dashboard's lease rows.
// Kept separate from the React tree so the time math (TTL remaining, started-at)
// is unit-testable without rendering.

// A Go zero time.Time marshals to this RFC3339 string. The control API sends it
// for a lease that carried no positive TTL, so we treat it — and any value at or
// before the Unix epoch — as "no expiry set".
const ZERO_TIME = '0001-01-01T00:00:00Z'

/** Report whether an RFC3339 timestamp is absent, unparseable, or Go's zero time. */
export function isZeroTime(iso: string): boolean {
  if (!iso || iso === ZERO_TIME) {
    return true
  }
  const t = Date.parse(iso)
  return Number.isNaN(t) || t <= 0
}

/**
 * Format a non-negative duration in seconds as a compact human string:
 * `2h 5m`, `4m 12s`, or `9s`. Sub-minute durations keep seconds; longer ones
 * drop to the two most-significant units.
 */
export function formatDuration(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds))
  const h = Math.floor(s / 3600)
  const m = Math.floor((s % 3600) / 60)
  const sec = s % 60
  if (h > 0) {
    return `${h}h ${m}m`
  }
  if (m > 0) {
    return `${m}m ${sec}s`
  }
  return `${sec}s`
}

/**
 * Human TTL-remaining text for a lease's `expiresAt`, relative to `now` (ms since
 * epoch). Returns `no expiry` when the lease has no TTL, `expired` once the
 * deadline has passed, or a compact remaining duration otherwise.
 */
export function ttlRemaining(expiresAt: string, now: number): string {
  if (isZeroTime(expiresAt)) {
    return 'no expiry'
  }
  const end = Date.parse(expiresAt)
  if (Number.isNaN(end)) {
    return 'no expiry'
  }
  const remainingMs = end - now
  if (remainingMs <= 0) {
    return 'expired'
  }
  return formatDuration(remainingMs / 1000)
}

/**
 * Format a lease's `startedAt` for display. Returns an em dash when the value is
 * missing/zero, the raw string when it will not parse, otherwise a locale
 * date-time.
 */
export function formatStartedAt(startedAt: string): string {
  if (isZeroTime(startedAt)) {
    return '—'
  }
  const t = Date.parse(startedAt)
  if (Number.isNaN(t)) {
    return startedAt
  }
  return new Date(t).toLocaleString()
}
