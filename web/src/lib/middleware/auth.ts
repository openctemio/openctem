/**
 * Server-side route protection for the proxy (src/proxy.ts).
 *
 * The proxy decides from cookies alone: is a session cookie present and does
 * it have the right shape. It never calls the API and never verifies a
 * signature or an expiry; the API does that on every call. So:
 *
 * - no session cookie (or a malformed one) on a protected page: redirect to
 *   /login?next=<the page>, and clear the tenant-selection cookies;
 * - a session cookie that LOOKS valid but is stale or revoked: the page loads,
 *   its first API call gets 401, and the client clears the cookies and goes to
 *   /login once (src/lib/auth/session-expired.ts). The proxy never redirects a
 *   signed-in-looking request, and never sends anyone away from /login, so the
 *   two cannot bounce a browser between them.
 *
 * The /login page uses hasSessionCookie() too, so the proxy and the page agree
 * on what "has a session" means.
 */

import { NextRequest, NextResponse } from 'next/server'

import { env } from '@/lib/env'
import { safeInternalHref } from '@/lib/safe-href'
import {
  ACCOUNT_ONLY_PAGES,
  API_PREFIX,
  CONTINUE_PATH,
  LOGIN_PATH,
  NEXT_PARAM,
  NO_ORGANIZATION_PAGES,
  ACCOUNT_HOME_PATH,
  isPublicRoute,
  underPrefix,
} from './config'

/** Reads one cookie's value. */
export type CookieReader = (name: string) => string | undefined

// ============================================
// ROUTE CLASSES
// ============================================

export { isPublicRoute }

export function isApiRoute(pathname: string): boolean {
  return underPrefix(pathname, API_PREFIX)
}

/** A page that needs the tenant session. Default: every page not listed public. */
export function requiresAuth(pathname: string): boolean {
  return !isApiRoute(pathname) && !isPublicRoute(pathname)
}

// ============================================
// COOKIE SHAPE
// ============================================

/** Longest cookie value we accept as a token (browsers cap a cookie at 4 KB). */
const MAX_TOKEN_LENGTH = 4096

/** header.payload.signature, base64url. Access and refresh tokens are JWTs. */
const JWT_SHAPE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/

export function looksLikeJwt(value: string | undefined): boolean {
  return !!value && value.length <= MAX_TOKEN_LENGTH && JWT_SHAPE.test(value)
}

/** Cookie names of the tenant session (configurable, like the rest of the app). */
export function sessionCookieNames() {
  return {
    access: env.auth.cookieName,
    refresh: env.auth.refreshCookieName,
    tenant: env.cookies.tenant,
    pendingTenants: env.cookies.pendingTenants,
    accountOnly: env.cookies.accountOnly,
  }
}

/**
 * The browser holds a tenant session: an access or refresh token cookie
 * shaped like a JWT. Presence and shape only; the API validates it.
 */
export function hasSessionCookie(read: CookieReader): boolean {
  const names = sessionCookieNames()
  if (looksLikeJwt(read(names.access)) || looksLikeJwt(read(names.refresh))) return true
  // Local development sign-in (never in a production build).
  return process.env.NODE_ENV === 'development' && !!read('dev_auth_token')
}

/**
 * An organization is open: the cookie holds the JSON the app writes, with the
 * organization's id. Anything else (v0.37.0 left a bare name after a sign-in
 * through the organization's provider) selects none, so /auth/continue opens
 * one. A routing hint only, like the markers below.
 */
function hasOpenOrganization(read: CookieReader): boolean {
  const raw = read(sessionCookieNames().tenant)
  if (!raw) return false
  // The cookie reader decodes the value once; a value it left encoded is read too.
  for (const text of [() => raw, () => decodeURIComponent(raw)]) {
    try {
      const value = JSON.parse(text()) as { id?: unknown } | null
      return typeof value?.id === 'string' && value.id !== ''
    } catch {
      // Not JSON in this form.
    }
  }
  return false
}

/**
 * The session belongs to a person with no organization: the web set the
 * account-only marker and there is no organization selected. A tenant cookie
 * wins, so a stale marker never hides an organization the person has opened.
 * A routing hint only; the API refuses every tenant route for such a token.
 */
export function isAccountOnlySession(read: CookieReader): boolean {
  const names = sessionCookieNames()
  return !!read(names.accountOnly) && !hasOpenOrganization(read)
}

/** A page an account-only session may open (exact path, trailing slash ignored). */
export function isAccountOnlyPage(pathname: string): boolean {
  const path = pathname.length > 1 ? pathname.replace(/\/+$/, '') : pathname
  return (ACCOUNT_ONLY_PAGES as readonly string[]).includes(path)
}

/**
 * The session has not chosen an organization yet: a refresh token, no
 * organization selected, and none of the markers the landing leaves (the
 * account-only marker, the picker's list). The callback's account token
 * alone is such a session: only /auth/continue knows where it belongs.
 */
export function needsLanding(read: CookieReader): boolean {
  const names = sessionCookieNames()
  return (
    looksLikeJwt(read(names.refresh)) &&
    !hasOpenOrganization(read) &&
    !read(names.accountOnly) &&
    !read(names.pendingTenants)
  )
}

/**
 * Signed in to several organizations, none chosen yet: the picker's list is
 * there and no organization is selected.
 */
function awaitsChoice(read: CookieReader): boolean {
  const names = sessionCookieNames()
  const list = read(names.pendingTenants)
  return !!list && list !== '[]' && !hasOpenOrganization(read) && looksLikeJwt(read(names.refresh))
}

/** A page that opens without an organization (picker, onboarding, account pages). */
export function isNoOrganizationPage(pathname: string): boolean {
  return (
    isAccountOnlyPage(pathname) ||
    NO_ORGANIZATION_PAGES.some((prefix) => underPrefix(pathname, prefix))
  )
}

/** Request helper kept for route handlers (GET /api/version). */
export function isAuthenticated(req: NextRequest): boolean {
  return hasSessionCookie((name) => req.cookies.get(name)?.value)
}

// ============================================
// DECISION
// ============================================

export type AuthDecision =
  | { type: 'allow' }
  | {
      type: 'redirect'
      /** Same-origin path and query of the page to go to. */
      location: string
      /** Cookies to expire on the redirect response. */
      clearCookies: string[]
    }

export interface AuthRequest {
  pathname: string
  /** The query string with its leading `?`, or ''. */
  search: string
  cookie: CookieReader
}

/**
 * The page to come back to after sign-in, as a same-origin path, or
 * undefined when there is none worth keeping (`/`) or it is not safe.
 */
export function returnPath(pathname: string, search: string): string | undefined {
  // `_rsc` is Next.js's cache-busting parameter on client navigations.
  const params = new URLSearchParams(search)
  params.delete('_rsc')
  const query = params.toString()
  const path = safeInternalHref(query ? `${pathname}?${query}` : pathname)
  if (!path || !path.startsWith('/') || path === '/') return undefined
  return path
}

function withNext(page: string, next: string | undefined): string {
  return next ? `${page}?${NEXT_PARAM}=${encodeURIComponent(next)}` : page
}

/**
 * What the proxy does with a page request. Pure: routes x cookies in, a
 * decision out (unit-tested in __tests__/route-protection.test.ts).
 */
export function decideAuth({ pathname, search, cookie }: AuthRequest): AuthDecision {
  if (isApiRoute(pathname) || isPublicRoute(pathname)) return { type: 'allow' }

  if (hasSessionCookie(cookie)) {
    // No organization: the account space is the only app page there is.
    if (isAccountOnlySession(cookie) && !isAccountOnlyPage(pathname)) {
      return { type: 'redirect', location: ACCOUNT_HOME_PATH, clearCookies: [] }
    }
    // No organization chosen yet: the landing picks it (or the account space
    // with the reason the organization refused), then comes back here. It
    // always leaves one of the cookies needsLanding reads, so this runs once.
    if (needsLanding(cookie) && !isNoOrganizationPage(pathname)) {
      return {
        type: 'redirect',
        location: withNext(CONTINUE_PATH, returnPath(pathname, search)),
        clearCookies: [],
      }
    }
    // The person left the picker's step (for an invitation) without choosing.
    if (awaitsChoice(cookie) && !isNoOrganizationPage(pathname)) {
      return {
        type: 'redirect',
        location: withNext('/select-tenant', returnPath(pathname, search)),
        clearCookies: [],
      }
    }
    return { type: 'allow' }
  }

  const names = sessionCookieNames()
  // A tenant cookie without a session is stale (the next sign-in picks the
  // team again); a malformed token cookie would only be sent again.
  const clearCookies = [
    names.tenant,
    names.pendingTenants,
    names.accountOnly,
    names.access,
    names.refresh,
  ].filter((name) => cookie(name) !== undefined)
  return {
    type: 'redirect',
    location: withNext(LOGIN_PATH, returnPath(pathname, search)),
    clearCookies,
  }
}

/**
 * Run decideAuth on a request. Returns the redirect response, or null to let
 * the request through.
 */
export function handleAuth(req: NextRequest): NextResponse | null {
  // Page loads only. A POST to a page path is a Server Action (sign-out among
  // them), which answers for itself; redirecting it would turn the action
  // into a page load of /login and drop what it was doing.
  if (req.method !== 'GET' && req.method !== 'HEAD') return null

  const decision = decideAuth({
    pathname: req.nextUrl.pathname,
    search: req.nextUrl.search,
    cookie: (name) => req.cookies.get(name)?.value,
  })
  if (decision.type === 'allow') return null

  const target = req.nextUrl.clone()
  const [path, query = ''] = decision.location.split('?')
  target.pathname = path
  target.search = query ? `?${query}` : ''
  const response = NextResponse.redirect(target)
  for (const name of decision.clearCookies) {
    response.cookies.set(name, '', { maxAge: 0, path: '/' })
  }
  return response
}
