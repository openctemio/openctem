/**
 * Authentication State Store (Zustand)
 *
 * Manages authentication state for local auth
 *
 * Security:
 * - The access and refresh tokens live in httpOnly cookies only. No script
 *   on the page can read them, and this store never holds them.
 * - The store keeps what the UI needs: the user (claims the server read from
 *   the token) and when the session expires, to refresh it in time.
 * - Browser API calls go through the same-origin proxy (/api/v1), which
 *   attaches the token from the cookie on the server side.
 */

import { clearActivityDrafts } from '@/features/activity/lib/activity-storage'
import { clearFormDrafts, clearUnownedDrafts } from '@/lib/form-drafts'
import { clearRecentQueries } from '@/features/query/lib/recent'
import { create } from 'zustand'
import { devtools } from 'zustand/middleware'
import { clearAllStoredPermissions } from '@/lib/permission-storage'
import { clearAllLogoCaches } from '@/lib/logo-storage'
import { devLog } from '@/lib/logger'
import {
  onRefreshedElsewhere,
  RECENT_REFRESH_MS,
  refreshSessionShared,
} from '@/lib/auth-refresh-lock'
import {
  sessionEndedMessage,
  sessionEndReason,
  type SessionEndReason,
} from '@/features/auth/lib/session-ended'
import {
  refreshFailureAction,
  TWO_FACTOR_SETUP_PATH,
  twoFactorSetupHref,
  welcomeNoticeHref,
} from '@/lib/auth/refresh-failure'
import { routeToWelcomeOnce } from '@/lib/api/tenant-required'
import { csrfHeaders } from '@/lib/csrf-client'
import { validateRedirectUrl } from '@/lib/redirect'
import { getCookie, removeCookie } from '@/lib/cookies'
import { env } from '@/lib/env'
import { localLogoutAction } from '@/features/auth/actions/local-auth-actions'
import { clearKept } from '@/features/assistant/lib/keep'
import {
  announceSessionEnd,
  lastSessionEnd,
  sessionEndedElsewhere,
  watchSessionEnd,
} from '@/lib/session-end'
import { leaveWithoutAsking, signOutOrSay } from '@/lib/sign-out'
import { isSignedOutHere } from '@/lib/sign-out-reason'
import type { AuthUser, SessionSnapshot } from '@/lib/auth/session-claims'

export type { AuthUser, SessionSnapshot } from '@/lib/auth/session-claims'

// ============================================
// TYPES
// ============================================

export type AuthStatus = 'idle' | 'loading' | 'authenticated' | 'unauthenticated' | 'error'

interface AuthState {
  // State
  status: AuthStatus
  user: AuthUser | null
  /** When the access token expires (ms since the epoch). */
  expiresAt: number | null
  error: string | null

  // Actions
  logout: (postLogoutRedirectUri?: string) => void
  /** Applies a refreshed session (user claims and expiry, never a token). */
  applySession: (session: SessionSnapshot) => void
  /**
   * Forgets the session and what this browser kept for it. `keepOwned` leaves the
   * drafts that carry their person: nobody else is offered them.
   */
  clearAuth: (options?: { keepOwned?: boolean }) => void
  setError: (error: string) => void
  clearError: () => void

  // Computed
  isAuthenticated: () => boolean
  isTokenExpiring: () => boolean
  getTimeUntilExpiry: () => number
}

/**
 * The sign-in page for a session that ended. There is no /auth/login route
 * (it 404s); the page is /login and it reads `redirect`, which it validates.
 * Without an explicit target, the user comes back to the page they were on.
 */
export function loginPageUrl(
  returnUrl?: string,
  reauth?: { org?: string },
  reason?: SessionEndReason
): string {
  const target = returnUrl ?? `${window.location.pathname}${window.location.search}`
  const url = new URL('/login', window.location.origin)
  if (target && target !== '/' && !target.startsWith('/login')) {
    url.searchParams.set('redirect', target)
  }
  if (reauth) {
    // Step-up for an SSO account: the organization's sign-in buttons, and the
    // identity provider asked to authenticate the user again.
    if (reauth.org) url.searchParams.set('org', reauth.org)
    url.searchParams.set('reauth', '1')
  }
  // Why the session ended: the sign-in page says so (known values only).
  if (reason) url.searchParams.set('reason', reason)
  return `${url.pathname}${url.search}`
}

/** The current organization's slug, from the (JS-readable) tenant cookie. */
function currentTenantSlug(): string | undefined {
  const raw = getCookie(env.cookies.tenant)
  if (!raw) return undefined
  try {
    const slug = (JSON.parse(raw) as { slug?: unknown }).slug
    return typeof slug === 'string' && slug ? slug : undefined
  } catch {
    return undefined
  }
}

let sessionEnding = false

/**
 * The session is gone (the API answered 401 and the refresh failed): clear the
 * session cookies, then go to the sign-in page, once per page.
 *
 * The cookies must go first. The proxy (src/proxy.ts) and /login treat a
 * session cookie as "signed in" without validating it, so a stale cookie left
 * behind would send the browser from /login straight back to the page that
 * just failed. The JS store cannot clear the httpOnly cookies itself; the
 * sign-out server action does (and ends the session on the API), then
 * redirects to `/login?redirect=<this page>`.
 */
export function endSessionAndSignIn(
  returnUrl?: string,
  options?: { reason?: SessionEndReason }
): void {
  if (sessionEnding || typeof window === 'undefined') return
  // Another tab has ended it already, and somebody may be signed in again:
  // that session is not this page's to end.
  if (sessionEndedElsewhere()) {
    leaveEndedPage()
    return
  }
  sessionEnding = true
  const target = loginPageUrl(returnUrl, undefined, options?.reason)
  // The team cookies are JS-readable: drop them now, so even if the action
  // below cannot run, /login shows the form instead of sending the browser
  // back (it only skips the form when a team is selected).
  removeCookie(env.cookies.tenant)
  removeCookie(env.cookies.pendingTenants)
  announceSessionEnd({ signedOut: false, reason: options?.reason })
  localLogoutAction(target).catch(() => {
    window.location.href = target
  })
}

/**
 * The session of this page ended in another tab. Its data leaves the screen at
 * once and the sign-in page opens in its place. After a sign-out nothing kept for
 * later stays; when the session ended by itself, this tab leaves the drafts that
 * carry their person. Nothing is ended here: the next person may be signed in already.
 */
function leaveEndedPage(): void {
  const { signedOut, reason } = lastSessionEnd()
  sessionEnding = true
  authPermanentlyFailed = true
  document.body.style.display = 'none'
  useAuthStore.getState().clearAuth({ keepOwned: !signedOut })
  if (signedOut) clearKept()
  leaveWithoutAsking()
  const known = sessionEndedMessage(reason) ? (reason as SessionEndReason) : undefined
  window.location.replace(signedOut ? '/login' : loginPageUrl(undefined, undefined, known))
}

/**
 * Sign in again at the identity provider to confirm an action. The session
 * stays: a provider that confirms no new sign-in must not leave the person
 * signed out. The new session replaces it (handleSSOCallback).
 */
export function signInAgainAtProvider(returnUrl?: string): void {
  window.location.assign(loginPageUrl(returnUrl, { org: currentTenantSlug() }))
}

function redirectToLogin(returnUrl?: string): void {
  endSessionAndSignIn(returnUrl)
}

// ============================================
// STORE
// ============================================

export const useAuthStore = create<AuthState>()(
  devtools(
    (set, get) => ({
      // Initial State
      status: 'unauthenticated',
      user: null,
      expiresAt: null,
      error: null,

      // Actions
      logout: (postLogoutRedirectUri?: string) => {
        // The state goes only once this browser is signed out (src/lib/sign-out.ts).
        void signOutOrSay(validateRedirectUrl(postLogoutRedirectUri, '/login'), get().clearAuth)
      },

      applySession: (session: SessionSnapshot) => {
        const expiresIn = Math.floor((session.expiresAt - Date.now()) / 1000)
        if (expiresIn <= 0) {
          set({ status: 'error', error: 'Session is expired' })
          console.error('Session update failed: Session is expired')
          return
        }
        authPermanentlyFailed = false
        set({
          status: 'authenticated',
          user: session.user,
          expiresAt: session.expiresAt,
          error: null,
        })
        setupTokenRefresh(expiresIn)
      },

      clearAuth: (options) => {
        set({
          status: 'unauthenticated',
          user: null,
          expiresAt: null,
          error: null,
        })

        clearAllStoredPermissions()
        clearAllLogoCaches()
        if (options?.keepOwned) {
          clearUnownedDrafts()
        } else {
          clearFormDrafts()
          clearActivityDrafts()
        }
        clearRecentQueries()
      },

      setError: (error: string) => {
        set({ status: 'error', error })
      },

      clearError: () => {
        set({ error: null })
      },

      // Computed
      isAuthenticated: () => {
        const state = get()
        return (
          state.status === 'authenticated' &&
          state.user !== null &&
          state.expiresAt !== null &&
          state.expiresAt > Date.now()
        )
      },

      isTokenExpiring: () => {
        const expiresIn = get().getTimeUntilExpiry()
        return expiresIn > 0 && expiresIn < 300
      },

      getTimeUntilExpiry: () => {
        const { expiresAt } = get()
        if (expiresAt === null) return 0
        return Math.max(0, Math.floor((expiresAt - Date.now()) / 1000))
      },
    }),
    {
      name: 'auth-store',
      enabled: process.env.NODE_ENV === 'development',
    }
  )
)

// ============================================
// HELPER FUNCTIONS
// ============================================

let authRefreshTimeout: ReturnType<typeof setTimeout> | null = null
// Every tab's store follows the refresh any tab made (the cookies are shared).
const refreshedElsewhereWired =
  typeof window !== 'undefined' &&
  onRefreshedElsewhere((session) => {
    if (useAuthStore.getState().status === 'authenticated') {
      useAuthStore.getState().applySession(session)
    }
  })
if (typeof window !== 'undefined') {
  watchSessionEnd(() => sessionEnding || isSignedOutHere(), leaveEndedPage)
}
let isRefreshingToken = false
let authPermanentlyFailed = false
let refreshRetryCount = 0
const MAX_REFRESH_RETRIES = 3
const RETRY_DELAYS = [2000, 5000, 10000] // Exponential backoff: 2s, 5s, 10s
let lastRedirectTime = 0
const REDIRECT_COOLDOWN_MS = 10000 // Prevent redirect loops: 10s cooldown

function setupTokenRefresh(expiresIn: number): void {
  if (authRefreshTimeout) {
    clearTimeout(authRefreshTimeout)
    authRefreshTimeout = null
  }

  if (authPermanentlyFailed) return
  if (expiresIn < 60 || expiresIn > 86400) return

  // Reset retry count on successful token update
  refreshRetryCount = 0

  const refreshIn = Math.max(0, (expiresIn - 300) * 1000)

  if (typeof window !== 'undefined') {
    authRefreshTimeout = setTimeout(() => attemptTokenRefresh(), refreshIn)
  }
}

async function attemptTokenRefresh(): Promise<void> {
  if (authPermanentlyFailed || isRefreshingToken) return

  devLog.log(
    `[Auth] Token expiring soon, refreshing... (attempt ${refreshRetryCount + 1}/${MAX_REFRESH_RETRIES})`
  )
  isRefreshingToken = true
  // The organization being refreshed, read before a refused refresh drops its
  // cookie: the account space names it.
  const refreshedSlug = currentTenantSlug()

  try {
    // One refresh for the whole browser (refreshSessionShared): tabs take
    // turns, a refresh another tab just made is reused, and a dead session is
    // not refreshed again. The refresh token rotates and reuse revokes it.
    const outcome = await refreshSessionShared(() =>
      fetch('/api/auth/refresh', {
        method: 'POST',
        credentials: 'include',
        headers: csrfHeaders(),
      })
    )

    if (outcome.ok) {
      devLog.log('[Auth] Token refreshed successfully')
      refreshRetryCount = 0
      if (outcome.session) {
        useAuthStore.getState().applySession(outcome.session)
      } else if (!refreshedElsewhereWired && typeof window !== 'undefined') {
        // Another tab refreshed and no channel told this tab its session: check
        // again once that refresh is no longer recent.
        authRefreshTimeout = setTimeout(() => attemptTokenRefresh(), RECENT_REFRESH_MS + 1000)
      }
    } else {
      // The refresh's answer decides (refresh-failure.ts): only a dead
      // session signs the person out.
      const action = refreshFailureAction(outcome.status, outcome.code)
      if (action === 'two_factor_setup') {
        // An organization requires two-factor authentication this session has
        // not proven. They stay signed in: the setup page enrolls them (or asks
        // for the code), re-mints the tenant token and returns here.
        devLog.warn('[Auth] Two-factor setup required, opening the setup page')
        authPermanentlyFailed = true
        redirectToTwoFactorSetup()
        return
      }
      if (action === 'account_space') {
        // The organization does not admit this session (suspended, its
        // identity provider required, a verified address or a work account
        // needed): the account space names the reason and its one next step.
        authPermanentlyFailed = true
        if (typeof window !== 'undefined') {
          routeToWelcomeOnce(window.location, welcomeNoticeHref(outcome.code, refreshedSlug))
        }
        return
      }
      if (action === 'sign_out') {
        devLog.warn('[Auth] Session ended, redirecting to login')
        authPermanentlyFailed = true
        useAuthStore.getState().clearAuth()
        safeRedirectToLogin(sessionEndReason(outcome.code))
        return
      }
      // Server or network failure — retry with backoff
      handleRefreshRetry(`Server error: ${outcome.code || outcome.status}`)
    }
  } catch (error) {
    // Network error — retry with backoff
    handleRefreshRetry(`Network error: ${error instanceof Error ? error.message : 'unknown'}`)
  } finally {
    setTimeout(() => {
      isRefreshingToken = false
    }, 1000)
  }
}

function handleRefreshRetry(reason: string): void {
  refreshRetryCount++
  if (refreshRetryCount >= MAX_REFRESH_RETRIES) {
    devLog.error(`[Auth] Token refresh failed after ${MAX_REFRESH_RETRIES} attempts: ${reason}`)
    authPermanentlyFailed = true
    useAuthStore.getState().clearAuth()
    safeRedirectToLogin()
  } else {
    const delay = RETRY_DELAYS[refreshRetryCount - 1] || 10000
    devLog.warn(`[Auth] Token refresh failed (${reason}), retrying in ${delay}ms...`)
    authRefreshTimeout = setTimeout(() => attemptTokenRefresh(), delay)
  }
}

/**
 * Redirect to login with cooldown to prevent redirect loops.
 * If a redirect happened within the last 10 seconds, skip.
 */
function safeRedirectToLogin(reason?: SessionEndReason): void {
  const now = Date.now()
  if (now - lastRedirectTime < REDIRECT_COOLDOWN_MS) {
    devLog.warn('[Auth] Redirect cooldown active, skipping redirect to prevent loop')
    return
  }
  lastRedirectTime = now
  endSessionAndSignIn(undefined, { reason })
}

/** Send a signed-in person whose refresh was refused for 2FA to the setup page. */
function redirectToTwoFactorSetup(): void {
  if (typeof window === 'undefined') return
  if (window.location.pathname.startsWith(TWO_FACTOR_SETUP_PATH)) return
  const back = `${window.location.pathname}${window.location.search}`
  window.location.assign(twoFactorSetupHref(back))
}

export function resetAuthFailureFlag(): void {
  authPermanentlyFailed = false
}

// ============================================
// SELECTORS
// ============================================

export const useUser = () => useAuthStore((state) => state.user)
export const useAuthStatus = () => useAuthStore((state) => state.status)
export const useIsAuthenticated = () => useAuthStore((state) => state.isAuthenticated())
export const useUserRoles = () => useAuthStore((state) => state.user?.roles || [])
export const useHasRole = (role: string) =>
  useAuthStore((state) => state.user?.roles.includes(role) || false)

// ============================================
// ACTIONS
// ============================================

export const logoutUser = (postLogoutRedirectUri?: string) => {
  useAuthStore.getState().logout(postLogoutRedirectUri)
}

export const forceLogin = (returnUrl?: string) => {
  useAuthStore.getState().clearAuth()
  redirectToLogin(returnUrl)
}
