/**
 * A session that ends in one tab ends the pages of the browser's other tabs.
 *
 * The tab where it ends leaves a note in localStorage: a random number, whether
 * the person signed out, and the known reason if not. No token and no person. The
 * other tabs hear of it at once (the `storage` event). A tab the browser had put
 * to sleep, or a page restored by the Back button, compares the note when it is
 * shown again: it differs from the one that was there when the page loaded.
 *
 * Pages that need no session stay as they are.
 *
 * Design: web/docs/organization-switch.md
 */

import { isPublicRoute } from '@/lib/middleware/config'

const KEY = 'openctem:session-ended'

function read(): string | null {
  try {
    return typeof window === 'undefined' ? null : window.localStorage.getItem(KEY)
  } catch {
    return null
  }
}

/** The note this page knows: a later one means a session ended since. */
let known = read()

/** How the session ended. */
export interface SessionEnd {
  /** The person signed out; otherwise it ended by itself. */
  signedOut: boolean
  /** Why it ended by itself, if known. */
  reason?: string
}

/** The last end. A note that cannot be read counts as a sign-out: nothing is kept. */
export function lastSessionEnd(): SessionEnd {
  try {
    const note = JSON.parse(read() ?? '{}') as { signedOut?: unknown; reason?: unknown }
    return {
      signedOut: note.signedOut !== false,
      reason: typeof note.reason === 'string' ? note.reason : undefined,
    }
  } catch {
    return { signedOut: true }
  }
}

/** Tells the other tabs that this browser's session is over. */
export function announceSessionEnd(end: SessionEnd): void {
  const id = Array.from(crypto.getRandomValues(new Uint32Array(2)), (n) => n.toString(36)).join('')
  try {
    window.localStorage.setItem(KEY, JSON.stringify({ id, ...end }))
    known = read()
  } catch {
    // Storage blocked: the other tabs find out with their next request.
  }
}

/** Another tab ended the session this page was loaded with. */
export function sessionEndedElsewhere(): boolean {
  const note = read()
  return note !== null && note !== known
}

/**
 * Calls `leave` when this page must go: the session ended in another tab, or it
 * ended here (`isLeaving`) and the Back button brought the page back.
 */
export function watchSessionEnd(isLeaving: () => boolean, leave: () => void): void {
  const check = (restored = false) => {
    const ended = sessionEndedElsewhere()
    if (isPublicRoute(window.location.pathname)) {
      known = read()
      return
    }
    if (restored ? ended || isLeaving() : ended && !isLeaving()) leave()
  }
  window.addEventListener('storage', (e) => {
    if (e.key === KEY) check()
  })
  window.addEventListener('focus', () => check())
  window.addEventListener('pageshow', (e) => check(e.persisted))
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') check()
  })
}
