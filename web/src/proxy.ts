/**
 * Next.js 16 Proxy (formerly middleware.ts).
 *
 * It lives in src/ because the app does: Next.js only picks up proxy.ts next
 * to the `app` directory. For every page request:
 *
 * 1. Route protection (src/lib/middleware/auth.ts). A page that needs a session
 *    and has no session cookie of the right shape is redirected to
 *    /login?next=<page>.
 *    Cookie presence and shape only, no network call: the API validates the
 *    session on every call, and a stale cookie is cleared by the client on its
 *    first 401 (src/lib/auth/session-expired.ts). Public pages: PUBLIC_ROUTES.
 *
 * 2. Locale (src/lib/middleware/i18n.ts): the `locale` cookie, then
 *    Accept-Language, among the locales the app ships; passed to the root
 *    layout as `x-locale`.
 *
 * 3. Content-Security-Policy with a fresh script nonce
 *    (src/lib/middleware/csp.ts). Next.js reads the nonce from the request's
 *    policy and stamps it on its own scripts; `x-nonce` hands it to the root
 *    layout for the next-themes inline script.
 *
 * 4. Invitation links from before RFC-041 (/invitations/{token}) get a 307 to
 *    /invitations#token=..., so the token leaves the path
 *    (src/lib/middleware/invitation-link.ts).
 *
 * 5. CSRF (src/lib/server-auth-cookies.ts). A state-changing request to a page
 *    is a Server Action (sign-in, registration, password reset, invitation,
 *    second factor, SSO start, ...): it must come from this origin and echo
 *    the `csrf_token` cookie in `X-CSRF-Token`, or it gets a 403 before any
 *    action runs. Every page response that lacks the cookie sets one, so the
 *    pre-session forms have a token to echo. API routes check themselves.
 *    Only POST /mcp is answered before it: the usual wrong address of the MCP
 *    endpoint, a fixed 404 that runs nothing (src/lib/middleware/mcp-address.ts).
 *
 * 6. Refresh binding (src/lib/refresh-binding.ts). A signed-in page load without
 *    the binding cookie is answered once with the same address and the cookie,
 *    so the browser has it before the page's first call.
 *
 * Keep it cheap: no database, no API call, no JWT verification.
 *
 * @see https://nextjs.org/docs/app/guides/content-security-policy
 */

import { NextRequest, NextResponse } from 'next/server'
import { handleAuth } from '@/lib/middleware/auth'
import { detectLocale } from '@/lib/middleware/i18n'
import { cspForRequest, generateNonce } from '@/lib/middleware/csp'
import { handleLegacyInvitationLink } from '@/lib/middleware/invitation-link'
import { handleWrongMcpAddress } from '@/lib/middleware/mcp-address'
import { bindingFirst, ensureRefreshBindingCookie } from '@/lib/refresh-binding'
import { csrfRejection, ensureCsrfCookie } from '@/lib/server-auth-cookies'
import { SIGN_IN_TEST_WINDOW, appOrigin, buildSignInTestWindowCsp } from '@/lib/sign-in-test-window'

export function proxy(req: NextRequest) {
  // POST /mcp, no page of ours: a fixed 404 that names the MCP endpoint's path.
  const wrongMcp = handleWrongMcpAddress(req)
  if (wrongMcp) return wrongMcp

  // Server Actions: same origin and the double-submit pair, before anything runs.
  const csrf = csrfRejection(req)
  if (csrf) return csrf

  // Invitation links from before RFC-041 carry the token in the path.
  const invitation = handleLegacyInvitationLink(req)
  if (invitation) return invitation

  const redirect = handleAuth(req)
  if (redirect) {
    ensureCsrfCookie(req, redirect)
    ensureRefreshBindingCookie(req, redirect)
    return redirect
  }

  const again = bindingFirst(req)
  if (again) {
    ensureCsrfCookie(req, again)
    return again
  }

  const nonce = generateNonce()
  // The empty form page of the sign-in test pop-up: its form ends at the
  // identity provider, which the pages' own policy does not allow.
  const csp =
    req.nextUrl.pathname === SIGN_IN_TEST_WINDOW
      ? buildSignInTestWindowCsp(appOrigin())
      : cspForRequest(nonce)

  const headers = new Headers(req.headers)
  headers.set('x-nonce', nonce)
  headers.set('x-locale', detectLocale(req))
  headers.set('Content-Security-Policy', csp)

  const response = NextResponse.next({ request: { headers } })
  response.headers.set('Content-Security-Policy', csp)
  ensureCsrfCookie(req, response)
  ensureRefreshBindingCookie(req, response)
  return response
}

export const config = {
  matcher: [
    {
      // Documents only: API routes (JSON, the /api/v1 BFF and its WebSocket
      // upgrade, /api/health), the API's OAuth metadata and endpoints for MCP
      // clients (/.well-known/oauth-*, /oauth/authorize|token|revoke|register|device_authorization;
      // RFC-062),
      // Next.js assets, and static files carry no inline script, need no nonce
      // and handle their own auth. The consent page /oauth/consent and the
      // terminal code page /oauth/device are pages.
      source:
        '/((?!api/|\\.well-known/oauth-|oauth/(?:authorize|token|revoke|register|device_authorization)|_next/|favicon.ico|.*\\.(?:svg|png|jpg|jpeg|gif|webp|ico|txt|xml|json|webmanifest|js|css|map|woff2?)$).*)',
      missing: [
        { type: 'header', key: 'next-router-prefetch' },
        { type: 'header', key: 'purpose', value: 'prefetch' },
      ],
    },
  ],
}
