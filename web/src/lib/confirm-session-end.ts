/**
 * Asking the API to end a session, for the two sign-out routes (the app's
 * src/app/api/auth/logout and the console's /api/v1/admin/auth/logout).
 * Server only.
 *
 * A person who signs out often walks away at once, so a route that got the
 * request never leaves this browser signed in: it asks up to three times
 * within about five seconds, then clears the cookies either way and says
 * whether the API confirmed.
 */
export const SIGN_OUT_ATTEMPTS = 3
const ATTEMPT_TIMEOUT_MS = 1_500
const PAUSE_MS = 250

/** The session is over. Any other answer may come from a gateway, not the API. */
const isOver = (res: Response) => res.ok || res.status === 401

/**
 * Calls `ask` until an answer says that the session is over. Returns that
 * answer, or null when none did. The log line names the outcomes only, never a
 * token or an address.
 */
export async function confirmSessionEnd(
  ask: (signal: AbortSignal) => Promise<Response>,
  attempts: number = SIGN_OUT_ATTEMPTS
): Promise<Response | null> {
  const outcomes: string[] = []
  for (let n = 1; n <= attempts; n++) {
    if (n > 1) await new Promise((done) => setTimeout(done, PAUSE_MS))
    try {
      const res = await ask(AbortSignal.timeout(ATTEMPT_TIMEOUT_MS))
      if (isOver(res)) return res
      outcomes.push(String(res.status))
    } catch (error) {
      outcomes.push(
        error instanceof Error && error.name === 'TimeoutError' ? 'timeout' : 'unreachable'
      )
    }
  }
  console.error(`[sign-out] the API did not confirm the end of a session: ${outcomes.join(', ')}`)
  return null
}
