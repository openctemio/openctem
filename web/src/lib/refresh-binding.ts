/**
 * The refresh client binding: a random per-browser secret that ties the API's
 * refresh-token rotation grace to this browser (server/docs/architecture/session-refresh.md).
 *
 * `src/proxy.ts` sets it when a page is loaded without it, in its own HttpOnly
 * cookie. A signed-in browser gets it before the page (bindingFirst): the
 * page's first calls may refresh the session, and two of them with different
 * bindings would look like two browsers. `browserContextHeaders` forwards it to the API as
 * `X-Refresh-Client-Binding` on the server-to-server calls (`/auth/refresh`,
 * `/auth/token`). It never travels with the refresh token, so a copy of the
 * refresh token alone cannot collect a rotated successor inside the grace.
 * It grants nothing on its own: without a valid refresh token it is useless.
 */
import { createHash } from 'node:crypto'

import { NextResponse, type NextRequest } from 'next/server'

import { env } from '@/lib/env'

export const REFRESH_BINDING_COOKIE = 'refresh_bind'
export const REFRESH_BINDING_HEADER = 'X-Refresh-Client-Binding'

const BINDING_RE = /^[0-9a-f]{64}$/

/** A new random binding (256 bits, hex). */
export function newRefreshBinding(): string {
  const bytes = new Uint8Array(32)
  crypto.getRandomValues(bytes)
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
}

/** True when `value` is a binding this server issued (64 hex characters). */
export function isRefreshBinding(value: string | undefined | null): value is string {
  return typeof value === 'string' && BINDING_RE.test(value)
}

/** The binding in a raw `Cookie` request header, if it is well formed. */
export function refreshBindingFromCookieHeader(cookieHeader: string | null): string | undefined {
  if (!cookieHeader) return undefined
  for (const part of cookieHeader.split(';')) {
    const eq = part.indexOf('=')
    if (eq === -1 || part.slice(0, eq).trim() !== REFRESH_BINDING_COOKIE) continue
    const value = part.slice(eq + 1).trim()
    return isRefreshBinding(value) ? value : undefined
  }
  return undefined
}

/** Cookie options: HttpOnly (browser code never reads it), whole site. */
export function refreshBindingCookieOptions() {
  return {
    httpOnly: true,
    secure: process.env.SECURE_COOKIES !== 'false',
    sameSite: 'lax' as const,
    path: '/',
    maxAge: 400 * 24 * 60 * 60,
  }
}

/** A page load, not a client navigation: only that one starts the page's calls. */
function isPageLoad(request: NextRequest): boolean {
  return request.method === 'GET' && !!request.headers.get('accept')?.includes('text/html')
}

function hasBinding(request: NextRequest): boolean {
  return isRefreshBinding(request.cookies.get(REFRESH_BINDING_COOKIE)?.value)
}

/**
 * Sets a new binding on the answer to a page load without a valid one. Never
 * on a client navigation: the open page may have calls running without one.
 */
export function ensureRefreshBindingCookie(request: NextRequest, response: NextResponse): void {
  if (isPageLoad(request) && !hasBinding(request)) {
    response.cookies.set(REFRESH_BINDING_COOKIE, newRefreshBinding(), refreshBindingCookieOptions())
  }
}

/** Session and page (hashed) sent back for a binding, and when. */
const sentBack = new Map<string, number>()
const SENT_BACK_MS = 60_000
const MAX_SENT_BACK = 5_000

/**
 * The answer to a signed-in page load without a binding: the same page again,
 * with the binding set, so it is there before the page's first call. Null when
 * there is nothing to do. Once a minute per session and page, so a browser or a
 * proxy that drops the cookie still gets its page. The memory is this process's:
 * with several web servers that is at most one extra load on each of them.
 */
export function bindingFirst(request: NextRequest): NextResponse | null {
  const refreshToken = request.cookies.get(env.auth.refreshCookieName)?.value
  if (!refreshToken || !isPageLoad(request) || hasBinding(request)) return null
  // Next.js sends the path alone as the Location: "//name" would leave the site.
  if (request.nextUrl.pathname.startsWith('//')) return null
  const now = Date.now()
  for (const [key, at] of sentBack) if (now - at > SENT_BACK_MS) sentBack.delete(key)
  const key = createHash('sha256')
    .update(`${refreshToken}\u0000${request.nextUrl.pathname}`)
    .digest('hex')
  if (sentBack.has(key) || sentBack.size >= MAX_SENT_BACK) return null
  sentBack.set(key, now)
  const response = NextResponse.redirect(request.nextUrl, 307)
  response.headers.set('Cache-Control', 'no-store')
  ensureRefreshBindingCookie(request, response)
  return response
}
