/**
 * Single-flight session refresh for the Next.js server runtime.
 *
 * The API rotates the refresh token on every use and treats a token presented
 * again after its rotation as theft (it ends the session). A page load fires
 * many API calls at once; when the access cookie has expired, each one reaches
 * the server with the same refresh cookie, and requests the browser sent
 * before the first refresh answered keep carrying the old cookie after it.
 * Every route that refreshes (the /api/v1 proxy and /api/auth/refresh) goes
 * through this one function, so:
 *
 * - concurrent calls with the same refresh token share one API call;
 * - for a short while after it settles, late calls with that token get the
 *   same result instead of spending the token again (a success hands out the
 *   same rotated pair; a 401 is not retried with a token known to be dead).
 *
 * Entries are keyed by a SHA-256 of the tenant, the token and the browser's
 * refresh binding, never the values themselves, and a result only ever goes to
 * the browser that asked for it: a caller with the same token but another
 * binding, or none, asks the API, which decides. The API gives no rotation
 * grace to a refresh made without a binding, so one is shared only with callers
 * that have none either. The map lives on globalThis so every route module of
 * one server process shares it. The API's rotation grace covers the
 * same race across server processes.
 *
 * Design: server/docs/architecture/session-refresh.md
 */

import { createHash } from 'node:crypto'

import { browserContextHeaders } from '@/lib/api/browser-context-headers'
import { env } from '@/lib/env'
import { REFRESH_BINDING_HEADER } from '@/lib/refresh-binding'
import { rotatedRefreshToken } from '@/lib/server-auth-cookies'

/** A refresh the API accepted. */
export interface ServerRefreshSuccess {
  ok: true
  status: number
  accessToken: string
  /** The rotated refresh token (absent if the API did not send one). */
  refreshToken?: string
  expiresIn: number
  tenantId: string
  tenantSlug: string
  role: string
}

/** A refresh the API refused, or that could not reach it (status 0). */
export interface ServerRefreshFailure {
  ok: false
  status: number
  code?: string
  message?: string
}

export type ServerRefreshResult = ServerRefreshSuccess | ServerRefreshFailure

/** How long a settled result keeps answering late calls with the same token. */
export const SETTLED_REFRESH_TTL_MS = 20_000
/** Bound on remembered results, so a flood of bogus cookies cannot grow memory. */
const MAX_ENTRIES = 5_000
/** Most replaced refresh tokens remembered. */
const MAX_SPENT = 10_000

interface Flight {
  promise: Promise<ServerRefreshResult>
  settledAt?: number
}

type FlightStore = Map<string, Flight>

const STORE_KEY = '__openctemServerRefreshFlights'

function store(): FlightStore {
  const g = globalThis as typeof globalThis & { [STORE_KEY]?: FlightStore }
  if (!g[STORE_KEY]) g[STORE_KEY] = new Map()
  return g[STORE_KEY]
}

/**
 * Refresh tokens this server has exchanged for a newer one, as hashes. An
 * answer that took long still carries the tokens its own renewal obtained; when
 * the browser has moved on since (another renewal, a switch of organization),
 * storing them would replace the newer session with the older one. A second web
 * server does not know them: there the organization check of the next request
 * refuses the older token (src/lib/api/page-organization-check.ts).
 */
const SPENT_KEY = '__openctemSpentRefreshTokens'
/** As long as the access token an old answer could bring back lives. */
const SPENT_TTL_MS = 15 * 60 * 1000

function spentStore(): Map<string, number> {
  const g = globalThis as typeof globalThis & { [SPENT_KEY]?: Map<string, number> }
  if (!g[SPENT_KEY]) g[SPENT_KEY] = new Map()
  return g[SPENT_KEY]
}

function tokenHash(refreshToken: string): string {
  return createHash('sha256').update(refreshToken).digest('hex')
}

/** Records that the API has replaced this refresh token. */
export function noteRefreshTokenSpent(refreshToken: string, now = Date.now()): void {
  const spent = spentStore()
  const key = tokenHash(refreshToken)
  // Re-inserted last: the map stays ordered by time, so the oldest go first.
  spent.delete(key)
  spent.set(key, now)
  for (const [k, at] of spent) {
    if (now - at <= SPENT_TTL_MS && spent.size <= MAX_SPENT) break
    spent.delete(k)
  }
}

/** True when a newer renewal or switch has already replaced this refresh token. */
export function isRefreshTokenSpent(refreshToken: string, now = Date.now()): boolean {
  const at = spentStore().get(tokenHash(refreshToken))
  return at !== undefined && now - at <= SPENT_TTL_MS
}

/** Clears every remembered refresh (tests). */
export function resetServerRefreshFlights(): void {
  store().clear()
  spentStore().clear()
}

function flightKey(refreshToken: string, tenantId: string, binding: string): string {
  return createHash('sha256')
    .update(`${tenantId}\u0000${refreshToken}\u0000${binding}`)
    .digest('hex')
}

/** Results worth replaying: a success, or a refusal that will not change. */
function isRemembered(result: ServerRefreshResult): boolean {
  return result.ok || result.status === 401
}

function prune(flights: FlightStore, now: number): void {
  for (const [key, flight] of flights) {
    if (flight.settledAt !== undefined && now - flight.settledAt > SETTLED_REFRESH_TTL_MS) {
      flights.delete(key)
    }
  }
  // Still too many: drop the oldest settled entries (Map keeps insertion order).
  if (flights.size > MAX_ENTRIES) {
    for (const [key, flight] of flights) {
      if (flights.size <= MAX_ENTRIES) break
      if (flight.settledAt !== undefined) flights.delete(key)
    }
  }
}

/** Calls the API refresh endpoint once. */
export async function callRefreshEndpoint(
  refreshToken: string,
  tenantId: string
): Promise<ServerRefreshResult> {
  try {
    const response = await fetch(`${env.api.url}/api/v1/auth/refresh`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        // The browser's User-Agent, so the API's rotation grace sees the
        // browser as the client, not this server.
        ...(await browserContextHeaders()),
      },
      body: JSON.stringify({ refresh_token: refreshToken, tenant_id: tenantId }),
    })
    const data = await response.json().catch(() => ({}))
    if (!response.ok || !data?.access_token) {
      return {
        ok: false,
        status: response.status,
        code: typeof data?.code === 'string' ? data.code : undefined,
        message: typeof data?.message === 'string' ? data.message : undefined,
      }
    }
    return {
      ok: true,
      status: response.status,
      accessToken: data.access_token,
      // The API sends the rotated refresh token in Set-Cookie only.
      refreshToken: rotatedRefreshToken(response, data),
      expiresIn: data.expires_in || 900,
      tenantId: data.tenant_id,
      tenantSlug: data.tenant_slug,
      role: data.role,
    }
  } catch {
    return { ok: false, status: 0, code: 'REFRESH_UNREACHABLE' }
  }
}

/**
 * Refreshes the session for this refresh token and tenant, sharing one API
 * call with every concurrent and recent caller of the same browser presenting
 * the same token.
 */
export async function refreshSessionOnce(
  refreshToken: string,
  tenantId: string,
  call: (
    refreshToken: string,
    tenantId: string
  ) => Promise<ServerRefreshResult> = callRefreshEndpoint
): Promise<ServerRefreshResult> {
  const binding = (await browserContextHeaders())[REFRESH_BINDING_HEADER] ?? ''
  // No await from here to flights.set: parallel calls must find each other.
  const flights = store()
  const now = Date.now()
  prune(flights, now)

  const key = flightKey(refreshToken, tenantId, binding)
  const existing = flights.get(key)
  if (existing) return existing.promise

  const flight: Flight = {
    promise: call(refreshToken, tenantId).then(
      (result) => {
        if (result.ok) noteRefreshTokenSpent(refreshToken)
        if (isRemembered(result)) {
          flight.settledAt = Date.now()
        } else {
          flights.delete(key)
        }
        return result
      },
      (error: unknown) => {
        flights.delete(key)
        throw error
      }
    ),
  }
  flights.set(key, flight)
  return flight.promise
}
