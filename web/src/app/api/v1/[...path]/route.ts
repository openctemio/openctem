/**
 * API Proxy Route
 *
 * Proxies all requests to the backend API with authentication headers.
 * This allows the frontend to make requests without CORS issues.
 *
 * Authentication flow:
 * - Reads access token from httpOnly cookie (set by login action)
 * - If access token is missing but refresh token exists, auto-refresh first
 * - If backend returns 401, try to refresh and retry the request
 * - Forwards as Authorization header to backend
 * - Also forwards X-CSRF-Token; never an organization the client names
 */

import { cookies } from 'next/headers'
import { NextRequest, NextResponse } from 'next/server'

import { env } from '@/lib/env'

// Request bodies: at most 12 MiB, read into memory, except the import routes,
// which are streamed up to the API's own limit (src/lib/api/proxy-upload.ts).
export const maxDuration = 60 // seconds
export const dynamic = 'force-dynamic'
import { isInSwitchCooldown } from '@/lib/api/switch-cooldown'
import { applyClientIpHeaders } from '@/lib/api/client-ip-headers'
import { CONDITIONAL_REQUEST_HEADERS, proxyCacheHeaders } from '@/lib/api/proxy-cache-headers'
import { isBinaryContentType } from '@/lib/api/proxy-binary'
import {
  accessTokenOrganization,
  organizationMismatch,
  organizationMismatchResponse,
  statedOrganization,
} from '@/lib/api/page-organization-check'
import { isConsoleApiPath, proxyBackendPath } from '@/lib/api/proxy-path'
import {
  accessTokenExpiresSoon,
  limitBodyStream,
  ProxyBodyTooLargeError,
  proxyBodyPolicy,
} from '@/lib/api/proxy-upload'
import {
  copyProxiedHeaders,
  PROXIED_RESPONSE_HEADERS,
  PROXIED_STREAM_HEADERS,
} from '@/lib/api/proxy-response-headers'
import {
  EVENT_STREAM_HEADERS,
  EVENT_STREAM_TOKEN_SECONDS,
  isEventStream,
  opensEventStream,
} from '@/lib/api/proxy-stream'
import {
  isSensorProtocolPath,
  SENSOR_PROTOCOL_REFUSAL,
  SENSOR_PROTOCOL_REFUSAL_STATUS,
} from '@/lib/api/sensor-protocol-guard'
import { requestAccountToken } from '@/features/auth/lib/account-session'
import { mfaSetupCookieName, startsAuthenticatorSetup } from '@/features/auth/lib/mfa-setup-cookie'
import { devLog } from '@/lib/logger'
import { csrfRejection } from '@/lib/server-auth-cookies'
import { isRefreshTokenSpent, refreshSessionOnce } from '@/lib/server-refresh'

const ACCESS_TOKEN_COOKIE = env.auth.cookieName
const REFRESH_TOKEN_COOKIE = env.auth.refreshCookieName
const TENANT_COOKIE = env.cookies.tenant

interface RefreshResult {
  accessToken: string
  refreshToken?: string
  expiresIn: number
}

/**
 * Get tenant ID from tenant cookie
 */
async function getTenantId(): Promise<string | undefined> {
  const cookieStore = await cookies()
  const tenantCookie = cookieStore.get(TENANT_COOKIE)?.value
  if (tenantCookie) {
    try {
      const tenantInfo = JSON.parse(tenantCookie)
      return tenantInfo.id
    } catch {
      devLog.error('[Proxy] Failed to parse tenant cookie')
    }
  }
  return undefined
}

/** One account-only refresh at a time per refresh token. */
const accountRefreshLocks = new Map<string, Promise<RefreshResult | null>>()

function tryRefreshAccountToken(refreshToken: string): Promise<RefreshResult | null> {
  const existing = accountRefreshLocks.get(refreshToken)
  if (existing) return existing
  const pending = (async (): Promise<RefreshResult | null> => {
    try {
      const result = await requestAccountToken(refreshToken)
      if (!result.ok) return null
      return {
        accessToken: result.accessToken,
        refreshToken: result.refreshToken,
        expiresIn: result.expiresIn,
      }
    } finally {
      accountRefreshLocks.delete(refreshToken)
    }
  })()
  accountRefreshLocks.set(refreshToken, pending)
  return pending
}

/**
 * Refresh the access token with the caller's refresh token. Every refresh of
 * the web server goes through refreshSessionOnce: concurrent and recent calls
 * presenting the same refresh token share one API call, so parallel requests
 * of one browser never spend the rotating token twice.
 */
async function tryRefreshAccessToken(
  refreshToken: string,
  tenantId: string | undefined
): Promise<RefreshResult | null> {
  if (!tenantId) {
    // A person with no organization renews the account-only token instead
    // (the marker says so; the API refuses it for anyone who has one).
    if ((await cookies()).get(env.cookies.accountOnly)?.value) {
      return tryRefreshAccountToken(refreshToken)
    }
    devLog.log('[Proxy] Cannot refresh - no tenant ID')
    return null
  }
  const result = await refreshSessionOnce(refreshToken, tenantId)
  if (!result.ok) {
    devLog.log('[Proxy] Token refresh failed:', result.status, result.code)
    return null
  }
  return {
    accessToken: result.accessToken,
    refreshToken: result.refreshToken,
    expiresIn: result.expiresIn,
  }
}

/**
 * Set token cookies on a response. Tokens the browser has already replaced
 * (a switch of organization, a later renewal, while the API was answering)
 * are not stored: they would bring the older session back.
 */
function setTokenCookies(response: NextResponse, tokenData: RefreshResult): void {
  // Use the same SECURE_COOKIES knob as every other cookie writer (auth
  // refresh/switch-team/SSO routes, cookies-server.ts). Previously this
  // proxy keyed Secure off NODE_ENV instead, so the SAME cookie names got a
  // different Secure attribute depending on which path last wrote them —
  // a consistency bug that could intermittently drop cookies over HTTP.
  if (tokenData.refreshToken && isRefreshTokenSpent(tokenData.refreshToken)) return
  const secure = process.env.SECURE_COOKIES !== 'false'
  devLog.log('[Proxy] Setting token cookies, expires_in:', tokenData.expiresIn)

  // Set new access token cookie
  response.cookies.set(ACCESS_TOKEN_COOKIE, tokenData.accessToken, {
    httpOnly: true,
    secure,
    sameSite: 'lax',
    maxAge: tokenData.expiresIn,
    path: '/',
  })

  // Set new refresh token cookie if rotated
  if (tokenData.refreshToken) {
    response.cookies.set(REFRESH_TOKEN_COOKIE, tokenData.refreshToken, {
      httpOnly: true,
      secure,
      sameSite: 'lax',
      maxAge: 7 * 24 * 60 * 60, // 7 days
      path: '/',
    })
  }
}

/**
 * Make a request to the backend
 */
async function makeBackendRequest(
  backendUrl: string,
  method: string,
  headers: Headers,
  body: BodyInit | undefined,
  signal?: AbortSignal
): Promise<Response> {
  // A streamed body needs duplex 'half' (Node's fetch refuses it otherwise).
  const streamed = typeof ReadableStream !== 'undefined' && body instanceof ReadableStream
  return fetch(backendUrl, {
    method,
    headers,
    body,
    ...(signal ? { signal } : {}),
    ...(streamed ? { duplex: 'half' } : {}),
  } as RequestInit)
}

async function proxyRequest(
  request: NextRequest,
  params: { path: string[] }
): Promise<NextResponse> {
  // A sensor pointed at the web UI: it must talk to the API directly.
  if (isSensorProtocolPath(params.path)) {
    return NextResponse.json(SENSOR_PROTOCOL_REFUSAL, { status: SENSOR_PROTOCOL_REFUSAL_STATUS })
  }

  // The platform console is a separate site with its own API proxy: none
  // here, whatever the spelling of the path.
  if (isConsoleApiPath(params.path)) {
    return NextResponse.json({ error: 'NOT_FOUND', code: 'NOT_FOUND' }, { status: 404 })
  }

  // Every write here is authenticated by the browser's cookies (the session,
  // or for /auth/* the refresh cookie the API sets): same origin and the
  // double-submit pair, signed in or not. The API checks the pair again.
  const csrf = csrfRejection(request)
  if (csrf) return csrf

  const path = proxyBackendPath(params.path)
  if (path === null) {
    return NextResponse.json(
      { error: 'INVALID_PATH', code: 'INVALID_PATH', message: 'Invalid request path' },
      { status: 400 }
    )
  }
  const url = new URL(request.url)
  // Route is /api/v1/[...path], so we need to add /api/v1/ prefix for backend
  const backendUrl = `${env.api.url}/api/v1/${path}${url.search}`

  // Get access token from httpOnly cookie
  const cookieStore = await cookies()
  let accessToken = cookieStore.get(ACCESS_TOKEN_COOKIE)?.value
  const refreshToken = cookieStore.get(REFRESH_TOKEN_COOKIE)?.value

  // Debug: Log cookie status (reduced logging for production)
  devLog.log('[Proxy]', request.method, path, accessToken ? 'authenticated' : 'NO_TOKEN')

  // Track if we refreshed the token (to set cookie in response)
  let refreshedTokenData: RefreshResult | null = null

  const bodyPolicy = proxyBodyPolicy(request.method, path)
  // An event stream ends at the API when the browser goes away.
  const eventStream = opensEventStream(request.method, path)
  const abortSignal = eventStream ? request.signal : undefined

  // If access token is missing but refresh token exists, try to refresh BEFORE making request
  // Skip during post-switch cooldown to avoid stale refresh token errors.
  // A streamed upload cannot be sent again after a 401, so a token about to
  // expire is refreshed before it too. The API checks the session again while
  // it answers an event stream, so its token must outlive the answer.
  const refreshFirst =
    !accessToken ||
    (bodyPolicy.stream && accessTokenExpiresSoon(accessToken)) ||
    (eventStream && accessTokenExpiresSoon(accessToken, EVENT_STREAM_TOKEN_SECONDS))
  // The organization the page states (src/lib/page-organization.ts): compared
  // with the session, never forwarded and never used to choose one.
  const stated = statedOrganization(request)
  if (refreshFirst && refreshToken && !isInSwitchCooldown(refreshToken)) {
    devLog.log('[Proxy] Access token missing, attempting pre-request refresh...')
    const tenantId = await getTenantId()
    if (organizationMismatch(stated, tenantId)) return organizationMismatchResponse()
    refreshedTokenData = await tryRefreshAccessToken(refreshToken, tenantId)
    if (refreshedTokenData) {
      accessToken = refreshedTokenData.accessToken
      devLog.log('[Proxy] Pre-request token refresh successful')
    } else {
      devLog.warn('[Proxy] Pre-request token refresh failed')
    }
  }

  if (accessToken && organizationMismatch(stated, accessTokenOrganization(accessToken))) {
    devLog.warn('[Proxy] The page states another organization than the session')
    const refusal = organizationMismatchResponse()
    if (refreshedTokenData) setTokenCookies(refusal, refreshedTokenData)
    return refusal
  }

  // Build headers — preserve the original Content-Type for multipart uploads
  // (file attachments). For regular JSON requests, set application/json.
  const headers = new Headers()
  const incomingContentType = request.headers.get('content-type') || ''
  const isMultipart = incomingContentType.includes('multipart/form-data')
  if (isMultipart) {
    // Forward the original Content-Type WITH boundary parameter so the backend
    // can parse the multipart body. Do NOT set 'application/json'.
    headers.set('Content-Type', incomingContentType)
  } else {
    headers.set('Content-Type', 'application/json')
  }

  // Set Authorization header
  if (accessToken) {
    headers.set('Authorization', `Bearer ${accessToken}`)
  }

  // Forward refresh token + CSRF token cookies to the backend.
  //
  // The CSRF middleware on the backend (server/internal/infra/http/
  // middleware/csrf.go) uses the double-submit-cookie pattern:
  // the csrf_token cookie must match the X-CSRF-Token header. The
  // browser stores csrf_token as HttpOnly=false (JS-readable) so
  // client code can read it and set the header on mutations. If we
  // DON'T forward the cookie to the backend here, the backend sees
  // an empty cookie and CSRFOptional passes through unconditionally
  // — which would defeat the whole check. Forward both so the
  // backend's double-submit compare actually runs.
  const csrfCookie = cookieStore.get('csrf_token')?.value
  const cookieParts: string[] = []
  if (refreshToken) {
    cookieParts.push(`${REFRESH_TOKEN_COOKIE}=${refreshToken}`)
  }
  if (csrfCookie) {
    cookieParts.push(`csrf_token=${csrfCookie}`)
  }
  if (startsAuthenticatorSetup(request.method, path)) {
    const setup = cookieStore.get(mfaSetupCookieName())?.value
    if (setup) cookieParts.push(`${mfaSetupCookieName()}=${setup}`)
  }
  if (cookieParts.length > 0) {
    headers.set('Cookie', cookieParts.join('; '))
  }

  // Forward other relevant headers from client
  const forwardHeaders = [
    'accept',
    'accept-language',
    // NOTE: never forward a client-supplied 'x-tenant-id' — the Go API
    // derives tenant solely from the JWT. Forwarding it is a footgun.
    'x-csrf-token',
    'x-sensor-api-key', // For GET /sensors/{id}/config-templates — keeps key out of query string
    // Conditional GETs: the browser revalidates a kept response and the API
    // answers 304 when its ETag still matches.
    ...CONDITIONAL_REQUEST_HEADERS,
  ]
  forwardHeaders.forEach((header) => {
    const value = request.headers.get(header)
    if (value) {
      headers.set(header, value)
    }
  })

  // Client IP (X-Real-IP / X-Forwarded-For) for the API's per-organization IP
  // allowlist — forwarded ONLY when TRUST_PROXY_HEADERS=true, i.e. a reverse
  // proxy in front of the UI overwrites them. Otherwise they are browser-supplied
  // and would let a caller spoof its IP past the allowlist.
  applyClientIpHeaders(headers, request.headers)

  // Get request body for non-GET requests (need to read it once since it can only be read once).
  // For multipart uploads (file attachments), read as raw bytes to preserve binary content.
  // For JSON requests, read as text.
  let body: BodyInit | undefined
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    // Guard: reject oversized bodies before reading or forwarding them.
    const contentLength = parseInt(request.headers.get('content-length') || '0', 10)
    if (contentLength > bodyPolicy.limit) {
      return NextResponse.json({ error: 'Request body too large' }, { status: 413 })
    }
    if (bodyPolicy.stream && request.body) {
      // Import uploads go to the API as they arrive, never held in memory;
      // the counting stream cuts a body without an honest Content-Length.
      body = limitBodyStream(request.body, bodyPolicy.limit)
    } else if (isMultipart) {
      // Preserve binary content for file uploads — read as raw ArrayBuffer
      // and wrap in Uint8Array which fetch() accepts as BodyInit.
      const buffer = await request.arrayBuffer()
      body = new Uint8Array(buffer)
    } else {
      body = await request.text()
    }
  }

  try {
    // Make request to backend
    let response = await makeBackendRequest(backendUrl, request.method, headers, body, abortSignal)

    // Handle 401 Unauthorized - try to refresh token and retry ONCE
    // Skip during post-switch cooldown: tokens were just rotated by switch-team,
    // using the old refresh token would trigger "already been used" errors
    // A streamed body was consumed by the first attempt and cannot be resent.
    const replayable = !(typeof ReadableStream !== 'undefined' && body instanceof ReadableStream)
    if (
      response.status === 401 &&
      replayable &&
      refreshToken &&
      !refreshedTokenData &&
      !isInSwitchCooldown(refreshToken)
    ) {
      devLog.log('[Proxy] Got 401, attempting token refresh and retry...')
      const tenantId = await getTenantId()
      if (organizationMismatch(stated, tenantId)) return organizationMismatchResponse()
      refreshedTokenData = await tryRefreshAccessToken(refreshToken, tenantId)

      if (refreshedTokenData) {
        devLog.log('[Proxy] Token refresh successful, retrying original request...')
        // Update Authorization header with new token
        headers.set('Authorization', `Bearer ${refreshedTokenData.accessToken}`)

        // Retry the original request
        response = await makeBackendRequest(backendUrl, request.method, headers, body, abortSignal)
        devLog.log('[Proxy] Retry response:', response.status)
      } else {
        devLog.warn('[Proxy] Token refresh failed, returning original 401')
      }
    }

    // Handle 204 No Content - must return response without body
    if (response.status === 204) {
      const proxyResponse = new NextResponse(null, {
        status: 204,
        statusText: 'No Content',
      })
      // Still set cookies if we refreshed
      if (refreshedTokenData) {
        setTokenCookies(proxyResponse, refreshedTokenData)
      }
      return proxyResponse
    }

    // An event stream reaches the browser as it is written, never collected.
    if (isEventStream(response.headers.get('content-type'))) {
      const proxyResponse = new NextResponse(response.body, { status: response.status })
      copyProxiedHeaders(response.headers, proxyResponse.headers, PROXIED_RESPONSE_HEADERS)
      for (const [key, val] of Object.entries(EVENT_STREAM_HEADERS)) {
        proxyResponse.headers.set(key, val)
      }
      if (refreshedTokenData) {
        setTokenCookies(proxyResponse, refreshedTokenData)
      }
      return proxyResponse
    }

    // For binary content (images, PDFs, videos, downloads) — stream the
    // response body directly without reading as text. Reading binary data
    // via response.text() corrupts it (encoding mismatch).
    // Everything that is not JSON or text is passed through as bytes: an
    // allow-list of binary types missed DOCX/XLSX and corrupted every Word
    // report and template download (2026-10-12).
    const backendContentType = response.headers.get('content-type') || ''
    const isBinaryResponse = isBinaryContentType(backendContentType)

    if (isBinaryResponse) {
      const proxyResponse = new NextResponse(response.body, {
        status: response.status,
        statusText: response.statusText,
      })
      // Forward content headers
      copyProxiedHeaders(response.headers, proxyResponse.headers, PROXIED_STREAM_HEADERS)
      for (const [key, val] of Object.entries(
        proxyCacheHeaders(response.headers.get('cache-control'), Boolean(accessToken))
      )) {
        proxyResponse.headers.set(key, val)
      }
      if (refreshedTokenData) {
        setTokenCookies(proxyResponse, refreshedTokenData)
      }
      return proxyResponse
    }

    // Not Modified: the browser's kept copy is still current. A 304 has no
    // body; it carries the validator and the caching headers only.
    if (response.status === 304) {
      const notModified = new NextResponse(null, { status: 304 })
      for (const [key, val] of Object.entries(
        proxyCacheHeaders(
          response.headers.get('cache-control'),
          Boolean(accessToken),
          response.headers.get('etag')
        )
      )) {
        notModified.headers.set(key, val)
      }
      if (refreshedTokenData) {
        setTokenCookies(notModified, refreshedTokenData)
      }
      return notModified
    }

    // Get response body — wrap in try-catch to handle stream errors
    // (e.g. "Error in input stream" when backend closes connection mid-response)
    let responseText: string
    try {
      responseText = await response.text()
    } catch (streamError) {
      devLog.error('[Proxy] Failed to read response body:', streamError)
      return NextResponse.json(
        { error: 'STREAM_ERROR', message: 'Failed to read backend response' },
        { status: 502 }
      )
    }
    if (response.status >= 400) {
      devLog.log('[Proxy] Backend error:', response.status, responseText.substring(0, 200))
    }

    // Create response with same status and headers
    const proxyResponse = new NextResponse(responseText, {
      status: response.status,
      statusText: response.statusText,
    })

    // The API's content and security headers (CSP, nosniff, attachments).
    copyProxiedHeaders(response.headers, proxyResponse.headers, PROXIED_RESPONSE_HEADERS)
    // The API's caching decision (no-store on secrets, max-age on config),
    // keyed by the session cookie for authenticated responses.
    for (const [key, val] of Object.entries(
      proxyCacheHeaders(
        response.headers.get('cache-control'),
        Boolean(accessToken),
        response.headers.get('etag')
      )
    )) {
      proxyResponse.headers.set(key, val)
    }

    // Forward Set-Cookie headers from backend (important for auth endpoints)
    const setCookieHeaders = response.headers.getSetCookie()
    if (setCookieHeaders && setCookieHeaders.length > 0) {
      setCookieHeaders.forEach((cookie) => {
        proxyResponse.headers.append('Set-Cookie', cookie)
      })
    }

    // If we refreshed the token, set the new cookies in response
    if (refreshedTokenData) {
      setTokenCookies(proxyResponse, refreshedTokenData)
    }

    return proxyResponse
  } catch (error) {
    // A streamed upload cut at its limit: fetch rejects with the stream's
    // error, or with a TypeError whose cause it is.
    const cause = error instanceof Error ? (error as Error & { cause?: unknown }).cause : undefined
    if (error instanceof ProxyBodyTooLargeError || cause instanceof ProxyBodyTooLargeError) {
      return NextResponse.json({ error: 'Request body too large' }, { status: 413 })
    }
    devLog.error('[Proxy] Connection error:', error)
    // The detail stays in the server log; the browser gets a fixed message.
    return NextResponse.json(
      { error: 'PROXY_ERROR', message: 'Failed to connect to backend' },
      { status: 502 }
    )
  }
}

export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ path: string[] }> }
) {
  return proxyRequest(request, await params)
}

export async function POST(
  request: NextRequest,
  { params }: { params: Promise<{ path: string[] }> }
) {
  return proxyRequest(request, await params)
}

export async function PUT(
  request: NextRequest,
  { params }: { params: Promise<{ path: string[] }> }
) {
  return proxyRequest(request, await params)
}

export async function PATCH(
  request: NextRequest,
  { params }: { params: Promise<{ path: string[] }> }
) {
  return proxyRequest(request, await params)
}

export async function DELETE(
  request: NextRequest,
  { params }: { params: Promise<{ path: string[] }> }
) {
  return proxyRequest(request, await params)
}
