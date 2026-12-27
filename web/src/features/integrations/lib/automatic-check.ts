/**
 * The check a connection's page starts by itself, once in 24 hours for each
 * connection (server/docs/specs/ticketing-connection-page.md, R10). The stored
 * result of a test ends the reason for another one; this covers a test that
 * left no result, or that still runs when the person comes back.
 */
const ONCE_IN = 24 * 60 * 60 * 1000
const startedAt = new Map<string, number>()

/** True when the check may start now; it then counts as started. */
export function startAutomaticCheck(integrationId: string, now = Date.now()): boolean {
  const last = startedAt.get(integrationId)
  if (last !== undefined && now - last < ONCE_IN) return false
  startedAt.set(integrationId, now)
  return true
}
