/**
 * Signing out, for every button a person presses.
 *
 * - The web app got the request: this browser is signed out. When the API did
 *   not confirm the end of the session, the sign-in page says so.
 * - The web app did not get it: the cookies are HttpOnly, so nothing here can
 *   sign the browser out. Nobody is sent to the sign-in page as if it had
 *   worked: the page says "You are still signed in", and "Try again" sends the
 *   sign-out again.
 */
import { toast } from 'sonner'

import { clearKept } from '@/features/assistant/lib/keep'
import { csrfHeaders } from '@/lib/csrf-client'
import { getDictionary, translate } from '@/lib/i18n'
import { announceSessionEnd } from '@/lib/session-end'
import { sessionLandingPath } from '@/lib/session-navigation'
import { setSignedOutHere, SIGN_OUT_UNCONFIRMED } from '@/lib/sign-out-reason'

export const SIGN_OUT_ENDPOINT = '/api/auth/logout'
const TIMEOUT_MS = 15_000

/** Leaving is decided: no page asks again about unsaved changes. */
export function leaveWithoutAsking(): void {
  window.addEventListener('beforeunload', (e) => e.stopImmediatePropagation(), { capture: true })
}

function send(): Promise<Response> {
  return fetch(SIGN_OUT_ENDPOINT, {
    method: 'POST',
    headers: csrfHeaders(),
    credentials: 'same-origin',
    signal: AbortSignal.timeout(TIMEOUT_MS),
  })
}

/** Any page answer sets the CSRF cookie when the browser has none (src/proxy.ts). */
async function fetchCsrfCookie(): Promise<void> {
  await fetch('/login', {
    method: 'HEAD',
    cache: 'no-store',
    credentials: 'same-origin',
    redirect: 'manual',
    signal: AbortSignal.timeout(TIMEOUT_MS),
  })
}

/**
 * `target` with the reason, which only the sign-in page explains: any other
 * target opens from there after signing in.
 */
function withUnconfirmed(target: string): string {
  let url = new URL(target, window.location.origin)
  if (url.pathname !== '/login') {
    url = new URL('/login', window.location.origin)
    url.searchParams.set('redirect', target)
  }
  url.searchParams.set('reason', SIGN_OUT_UNCONFIRMED)
  return `${url.pathname}${url.search}${url.hash}`
}

/**
 * Signs this browser out, then opens `target` (a same-origin path) as a new
 * page. Returns false, with everything as it was, when it is still signed in.
 */
export async function signOut(target = '/login', onSignedOut?: () => void): Promise<boolean> {
  let confirmed: boolean
  setSignedOutHere(true)
  try {
    let res = await send()
    if (res.status === 403) {
      // The page's CSRF token is missing or old: get a fresh one, once.
      await fetchCsrfCookie()
      res = await send()
    }
    if (!res.ok) {
      setSignedOutHere(false)
      return false
    }
    confirmed = ((await res.json()) as { confirmed?: boolean }).confirmed !== false
  } catch {
    setSignedOutHere(false)
    return false
  }
  try {
    window.sessionStorage.removeItem('app_user')
  } catch {
    // Storage may be blocked; the session is what matters.
  }
  clearKept()
  onSignedOut?.()
  announceSessionEnd({ signedOut: true })
  leaveWithoutAsking()
  const landing = sessionLandingPath(target, '/login')
  window.location.assign(confirmed ? landing : withUnconfirmed(landing))
  return true
}

/** signOut for a button without a dialog: a failure stays on the screen with "Try again". */
export async function signOutOrSay(target = '/login', onSignedOut?: () => void): Promise<boolean> {
  if (await signOut(target, onSignedOut)) return true
  const dict = getDictionary(document.documentElement.lang || undefined)
  toast.error(translate(dict, 'auth.signOut.failedTitle', 'You are still signed in'), {
    id: 'sign-out-failed',
    description: translate(
      dict,
      'auth.signOut.failedBody',
      'The sign-out did not reach the server. Try again before you leave this computer.'
    ),
    duration: Infinity,
    className: 'pointer-events-auto',
    action: {
      label: translate(dict, 'auth.signOut.tryAgain', 'Try again'),
      onClick: () => void signOutOrSay(target, onSignedOut),
    },
  })
  return false
}
