/**
 * The pause after a switch of organization.
 *
 * A switch replaces the browser's refresh token. Requests the browser sent just
 * before still carry the old one: for a moment the proxy does not renew with it,
 * because the API takes a second use of a replaced token for theft and ends the
 * session.
 *
 * It belongs to that one refresh token, so a switch never holds back another
 * browser. Tokens are kept as hashes, on globalThis so that the switch route and
 * the proxy share them.
 */

import { createHash } from 'node:crypto'

const COOLDOWN_MS = 3000
/** Most tokens remembered: far more switches than one server sees in 3 seconds. */
const MAX_TOKENS = 5_000

const STORE_KEY = '__openctemSwitchedRefreshTokens'

function store(): Map<string, number> {
  const g = globalThis as typeof globalThis & { [STORE_KEY]?: Map<string, number> }
  if (!g[STORE_KEY]) g[STORE_KEY] = new Map()
  return g[STORE_KEY]
}

const hash = (refreshToken: string) => createHash('sha256').update(refreshToken).digest('hex')

/** Records that a switch has just replaced this refresh token. */
export function markSwitchTeamCompleted(refreshToken: string, now = Date.now()): void {
  const switched = store()
  const key = hash(refreshToken)
  // Re-inserted last: the map stays ordered by time, so the oldest go first.
  switched.delete(key)
  switched.set(key, now)
  for (const [k, at] of switched) {
    if (now - at < COOLDOWN_MS && switched.size <= MAX_TOKENS) break
    switched.delete(k)
  }
}

/** True for a moment after a switch replaced this refresh token. */
export function isInSwitchCooldown(refreshToken: string, now = Date.now()): boolean {
  const at = store().get(hash(refreshToken))
  return at !== undefined && now - at < COOLDOWN_MS
}
