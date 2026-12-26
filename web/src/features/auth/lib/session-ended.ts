/**
 * Why a session ended, carried to the sign-in page as `?reason=` so it can say
 * so instead of silently showing the form. Only these known values show a
 * message: a crafted link cannot put arbitrary text on the page.
 *
 * Design: server/docs/architecture/session-refresh.md
 */

import { isPublicRoute } from '@/lib/middleware/config'
import { isSignedOutHere, SIGN_OUT_UNCONFIRMED } from '@/lib/sign-out-reason'

export type SessionEndReason =
  | 'session_reused'
  | 'session_expired'
  | 'session_revoked'
  | 'own_sign_in_required'
  | 'organization_suspended'

/**
 * This page was opened with a session, and the person did not end it here. A
 * page that needs a session is only served with one (src/proxy.ts), so its
 * missing cookie means that the session ran out. On a page open to everybody
 * it may mean that nobody signed in.
 */
function hadSession(): boolean {
  return (
    typeof window !== 'undefined' && !isPublicRoute(window.location.pathname) && !isSignedOutHere()
  )
}

/** Maps the API's refusal code of a failed refresh to a reason. */
export function sessionEndReason(code: string | undefined): SessionEndReason | undefined {
  switch (code) {
    case 'REFRESH_TOKEN_REUSED':
      return 'session_reused'
    case 'REFRESH_TOKEN_EXPIRED':
    case 'SESSION_EXPIRED':
      return 'session_expired'
    // The refresh cookie itself is gone: the browser dropped it after days away.
    case 'NO_REFRESH_TOKEN':
      return hadSession() ? 'session_expired' : undefined
    case 'REFRESH_TOKEN_REVOKED':
    case 'REFRESH_TOKEN_INVALID':
      return 'session_revoked'
    case 'OWN_SIGN_IN_REQUIRED':
      return 'own_sign_in_required'
    case 'ORGANIZATION_SUSPENDED':
      return 'organization_suspended'
    default:
      return undefined
  }
}

/** The message key and English fallback for a `?reason=` value, if known. */
export function sessionEndedMessage(
  reason: string | null | undefined
): { key: string; fallback: string } | undefined {
  switch (reason) {
    case 'session_reused':
      return {
        key: 'auth.login.sessionEndedReused',
        fallback:
          'Your session was ended for your safety: the same sign-in was used from two places. Sign in again.',
      }
    case 'session_expired':
      return {
        key: 'auth.login.sessionExpired',
        fallback: 'Your session expired. Sign in again.',
      }
    case 'session_revoked':
      return {
        key: 'auth.login.sessionEndedRevoked',
        fallback:
          'Your session was ended: you signed out on another device, or an administrator ended it. Sign in again.',
      }
    case 'own_sign_in_required':
      return {
        key: 'auth.login.sessionEndedOwnSignIn',
        fallback:
          "You signed in through another organization's identity provider, which does not cover this organization. Sign in with your own account.",
      }
    case 'organization_suspended':
      return {
        key: 'auth.login.sessionEndedOrgSuspended',
        fallback:
          'The organization you were working in is suspended, so it cannot be opened. Sign in to reach your other organizations, or contact its administrator.',
      }
    case SIGN_OUT_UNCONFIRMED:
      return {
        key: 'auth.login.signOutUnconfirmed',
        fallback:
          'Signed out on this browser. The server could not confirm it. Sign in again later and choose "Sign out other devices" in your account.',
      }
    default:
      return undefined
  }
}
