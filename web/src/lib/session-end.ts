/**
 * A session that ends in one tab ends the pages of the browser's other tabs.
 *
 * The tab where it ends leaves a note in localStorage: a random number and, when
 * the person did not end it, the reason. No token and no person. The other tabs
 * hear of it at once (the `storage` event). A tab the browser had put to sleep,
 * or a page restored by the Back button, compares the note when it is shown
 * again: it differs from the one that was there when the page loaded.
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

function reasonOf(note: string | null): string | undefined {
  try {
    const reason = (JSON.parse(note ?? '{}') as { reason?: unknown }).reason
    return typeof reason === 'string' ? reason : undefined
  } catch {
    return undefined
  }
}

/** Tells the other tabs that this browser's session is over. */
export function announceSessionEnd(reason?: string): void {
  const id = Array.from(crypto.getRandomValues(new Uint32Array(2)), (n) => n.toString(36)).join('')
  try {
    window.localStorage.setItem(KEY, JSON.stringify({ id, reason }))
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
export function watchSessionEnd(
  isLeaving: () => boolean,
  leave: (reason: string | undefined) => void
): void {
  const check = (restored = false) => {
    const note = read()
    const ended = sessionEndedElsewhere()
    if (isPublicRoute(window.location.pathname)) {
      known = note
      return
    }
    if (restored ? ended || isLeaving() : ended && !isLeaving()) leave(reasonOf(note))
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
