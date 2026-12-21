/**
 * Where the admin-promotion token lives in the browser. Same rules as the
 * invitation token (features/auth/lib/invitation-token.ts): the e-mailed link
 * is `/admin-promotion#token=…` (a fragment never reaches a server or a
 * Referer), the token moves to this tab's sessionStorage and the fragment is
 * removed, so it survives the trip to /login and back, and API calls send it
 * in the body.
 */

export const ADMIN_PROMOTION_PAGE = '/admin-promotion'

const STORAGE_KEY = 'openctem.admin-promotion-token'

/** Tokens are 43 base64url characters; refuse anything else. */
const TOKEN_SHAPE = /^[A-Za-z0-9_-]{20,100}$/

function valid(token: string | null | undefined): token is string {
  return typeof token === 'string' && TOKEN_SHAPE.test(token)
}

/** Forgets the token (after an answer). */
export function clearAdminPromotionToken(): void {
  try {
    window.sessionStorage.removeItem(STORAGE_KEY)
  } catch {
    // nothing kept
  }
}

/**
 * The token: taken from the fragment when arriving from the link (then kept
 * for the tab and removed from the address bar and history), otherwise the
 * one kept for this tab.
 */
export function takeAdminPromotionToken(): string | undefined {
  if (typeof window === 'undefined') return undefined
  const hash = window.location.hash.replace(/^#/, '')
  if (hash) {
    const fromHash = new URLSearchParams(hash).get('token')
    if (fromHash !== null) {
      window.history.replaceState(
        window.history.state,
        '',
        window.location.pathname + window.location.search
      )
      if (!valid(fromHash)) return undefined
      try {
        window.sessionStorage.setItem(STORAGE_KEY, fromHash)
      } catch {
        // Storage unavailable: the page still works for this visit.
      }
      return fromHash
    }
  }
  try {
    const kept = window.sessionStorage.getItem(STORAGE_KEY)
    return valid(kept) ? kept : undefined
  } catch {
    return undefined
  }
}
