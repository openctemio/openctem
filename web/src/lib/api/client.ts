/**
 * API Client
 *
 * HTTP client for making authenticated requests to backend API
 * Automatically injects auth headers and handles errors
 */

import { endSessionAndSignIn, useAuthStore } from '@/stores/auth-store'
import type { ApiError, ApiRequestOptions, ApiResponse } from './types'
import { ApiClientError } from './error-handler'
import { documentTranslate } from './error-message'
import {
  isOrganizationSuspended,
  notifyOrganizationSuspended,
  organizationSuspendedMessage,
} from './organization-suspended'
import { IP_NOT_ALLOWED_MESSAGE, isIpNotAllowed, notifyIpNotAllowed } from './ip-not-allowed'
import { isStepUpRequired, requestStepUp, stepUpPromptOf } from './step-up'
import { isTenantRequired, routeToWelcomeOnce } from './tenant-required'
import {
  refreshFailureAction,
  TWO_FACTOR_SETUP_PATH,
  twoFactorSetupHref,
} from '@/lib/auth/refresh-failure'
import { dispatchPermissionStaleEvent } from '@/context/permission-provider'
import { env } from '@/lib/env'
import { devLog } from '@/lib/logger'
import { refreshSessionShared } from '@/lib/auth-refresh-lock'
import { sessionEndReason } from '@/features/auth/lib/session-ended'
import { coalesceGet } from './request-dedupe'
import { noteRateLimited } from './rate-limit-backoff'
import { readCsrfCookie } from '@/lib/csrf-client'
import {
  isTenantChangedError,
  notifyTenantChanged,
  tenantChangedTo,
  tenantRequestSignal,
} from '@/lib/tenant-epoch'
import { pageOrganizationHeaders } from '@/lib/page-organization'
import {
  isOrganizationMismatch,
  notifyOrganizationMismatch,
  organizationMismatchMessage,
  organizationMismatchReadMessage,
} from './organization-mismatch'

// ============================================
// CONFIGURATION
// ============================================

/**
 * Check if code is running on server or client
 */
function isServer(): boolean {
  return typeof window === 'undefined'
}

/**
 * The JS-readable csrf_token cookie (set on every page by src/proxy.ts and
 * rotated by the API at login), re-sent in X-CSRF-Token on mutations under
 * the double-submit-cookie pattern; see src/lib/server-auth-cookies.ts.
 * Empty on the server or when the cookie is absent.
 */
const readCSRFToken = readCsrfCookie

/**
 * CSRF-aware drop-in replacement for `fetch`, for the handful of call sites
 * that must keep raw-`Response` semantics (FormData uploads, `res.blob()`,
 * `res.status === 429` handling, fire-and-forget) and so cannot use the
 * higher-level {@link post}/{@link put}/{@link del} helpers (which throw on
 * non-2xx).
 *
 * It mirrors the double-submit-cookie logic in {@link apiClient}: on a
 * state-changing method it reads the JS-readable `csrf_token` cookie and
 * attaches it as `X-CSRF-Token`, and always sends credentials so the proxy
 * receives the auth + csrf cookies. Without the header the backend rejects
 * the mutation with `403 csrf_token_missing_header`. GET/HEAD are passed
 * through untouched. See server/internal/infra/http/middleware/csrf.go.
 *
 * An API call refused because the session was for another organization than
 * the page (alignOrganization) puts the session right too: a GET is then sent
 * once more, a write is answered with the refusal and the person is told.
 */
export async function csrfFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const opts: RequestInit = { credentials: 'include', ...init }
  const headers = new Headers(opts.headers)

  if (!isServer() && !headers.has('X-CSRF-Token')) {
    const method = (opts.method || 'GET').toUpperCase()
    if (method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE') {
      const csrfToken = readCSRFToken()
      if (csrfToken) {
        headers.set('X-CSRF-Token', csrfToken)
      }
    }
  }

  opts.headers = headers
  const sentAt = Date.now()
  const response = await fetch(input, opts)
  if (response.status !== 409 || isServer() || !isApiCall(input)) return response
  const code = (
    (await response
      .clone()
      .json()
      .catch(() => null)) as { code?: string } | null
  )?.code
  if (!isOrganizationMismatch({ statusCode: 409, code })) return response
  const aligned = await alignOrganization(sentAt)
  if (!isRead(opts.method)) {
    if (aligned !== 'moved') notifyOrganizationMismatch()
    return response
  }
  return aligned === 'aligned' ? fetch(input, opts) : response
}

/** A call of the /api/v1 proxy (never the renewal itself, which would wait for itself). */
function isApiCall(input: RequestInfo | URL): boolean {
  const raw = input instanceof Request ? input.url : String(input)
  return new URL(raw, window.location.origin).pathname.startsWith('/api/v1/')
}

function isRead(method: string | undefined): boolean {
  const m = (method || 'GET').toUpperCase()
  return m === 'GET' || m === 'HEAD'
}

/**
 * Get API base URL
 *
 * - Client-side: Empty string (requests go to /api/v1/* which is proxied by Next.js)
 * - Server-side: Direct to backend URL (from env.api.url)
 */
export function getApiBaseUrl(): string {
  // On client-side, use empty base URL
  // Requests to /api/v1/* are handled by Next.js API route which proxies to backend
  if (!isServer()) {
    return ''
  }

  // On server-side, use direct backend URL (single source of truth)
  if (!process.env.BACKEND_API_URL && process.env.NODE_ENV === 'production') {
    throw new Error('BACKEND_API_URL is not defined. Please set it in environment variables.')
  }
  return env.api.url
}

/**
 * Default request timeout (30 seconds)
 */
const DEFAULT_TIMEOUT = 30000

/** Why the last refresh failed, carried to the sign-in page. */
let lastRefreshFailureCode: string | undefined
/** The HTTP status of the last failed refresh (0: no answer). */
let lastRefreshFailureStatus = 0

/**
 * Redirect lock to prevent multiple redirects to login
 * Once we decide to redirect, block all further auth attempts
 */
let isRedirectingToLogin = false

/**
 * Try to refresh the access token
 * Uses a mutex to prevent multiple concurrent refresh attempts
 * Returns true if refresh succeeded, false otherwise
 */
async function tryRefreshToken(options?: { force?: boolean }): Promise<boolean> {
  // Only attempt refresh in browser
  if (typeof window === 'undefined') {
    return false
  }

  // If already redirecting to login, don't attempt refresh
  if (isRedirectingToLogin) {
    devLog.log('[API Client] Already redirecting to login, skipping refresh')
    return false
  }

  // One refresh for the whole browser: concurrent callers share it, tabs take
  // turns and reuse a refresh another tab just made, and a dead session is
  // not refreshed again (refreshSessionShared).
  const outcome = await refreshSessionShared(
    () =>
      csrfFetch('/api/auth/refresh', {
        method: 'POST',
        credentials: 'include',
      }),
    options
  )
  if (outcome.ok) {
    devLog.log('[API Client] Token refresh successful')
    if (outcome.session) useAuthStore.getState().applySession(outcome.session)
    return true
  }
  lastRefreshFailureCode = outcome.code
  lastRefreshFailureStatus = outcome.status
  devLog.warn('[API Client] Token refresh failed:', outcome.status, outcome.code)
  return false
}

/**
 * Refreshes the session (access-token cookie) once, shared with the REST
 * client's 401 handling: concurrent callers in a tab share one refresh, and
 * tabs take turns (withAuthRefreshLock). The WebSocket client calls it when a
 * reconnect after a 4401 close fails (RFC-045). Resolves false when the
 * session cannot be refreshed.
 */
export function refreshSession(options?: { force?: boolean }): Promise<boolean> {
  return tryRefreshToken(options)
}

/** When this tab last put the session on the organization it renders (ms). */
let alignedAt = 0

/**
 * After a 409 ORGANIZATION_MISMATCH: makes the tab and the session name one
 * organization again.
 *
 * - `moved`: the browser is in another organization than this tab (another tab
 *   switched). The tab resets to it, as for every such switch.
 * - `aligned`: the browser is in the tab's organization and only the access
 *   token was for another one; it has been renewed, once however many requests
 *   were refused (a request sent before that renewal needs no second one).
 * - `failed`: the renewal was refused; its answer decides what happens next.
 */
async function alignOrganization(sentAt: number): Promise<'moved' | 'aligned' | 'failed'> {
  const moved = () => {
    if (!tenantChangedTo()) return false
    notifyTenantChanged()
    return true
  }
  if (moved()) return 'moved'
  if (sentAt >= alignedAt) {
    // Forced: the renewal another tab just made may be the one that was for
    // the other organization.
    if (!(await tryRefreshToken({ force: true }))) {
      if (moved()) return 'moved'
      handleRefreshFailure()
      return 'failed'
    }
    alignedAt = Date.now()
  }
  return moved() ? 'moved' : 'aligned'
}

/** Answers sent with the old token may still arrive just after a renewal. */
const STALE_RENEW_GAP_MS = 10_000
let lastStaleRenewAt = 0

/**
 * Renews the access token after an answer said its permission version is
 * outdated, at most once per STALE_RENEW_GAP_MS. Fire and forget: a failed
 * renewal leaves the 401 and 409 handling as it was.
 */
function renewStaleToken(): void {
  const now = Date.now()
  if (now - lastStaleRenewAt < STALE_RENEW_GAP_MS) return
  lastStaleRenewAt = now
  void tryRefreshToken()
}

/**
 * Acts on a failed refresh by its answer: sign out only for a dead session;
 * an organization that holds the session back sends the person to the step
 * that admits them (two-factor setup, or the account space); a server or
 * network failure changes nothing.
 */
function handleRefreshFailure(): void {
  if (typeof window === 'undefined') return
  switch (refreshFailureAction(lastRefreshFailureStatus, lastRefreshFailureCode)) {
    case 'sign_out':
      redirectToLoginOnce()
      return
    case 'two_factor_setup':
      if (!window.location.pathname.startsWith(TWO_FACTOR_SETUP_PATH)) {
        window.location.assign(
          twoFactorSetupHref(`${window.location.pathname}${window.location.search}`)
        )
      }
      return
    case 'account_space':
      routeToWelcomeOnce(window.location)
      return
    case 'keep':
      return
  }
}

/**
 * Redirect to login page and lock to prevent multiple redirects
 */
function redirectToLoginOnce(): void {
  if (isRedirectingToLogin) {
    devLog.log('[API Client] Already redirecting to login, skipping')
    return
  }

  if (typeof window === 'undefined') {
    return
  }

  // Don't redirect if already on login or auth pages
  if (
    window.location.pathname.startsWith('/login') ||
    window.location.pathname.startsWith('/auth')
  ) {
    return
  }

  isRedirectingToLogin = true
  devLog.log('[API Client] Auth failed permanently, redirecting to login')

  // Clear auth state
  useAuthStore.getState().clearAuth()

  // Delay redirect slightly to allow other in-flight requests to see the lock
  // This prevents multiple simultaneous 401 responses from racing. The
  // session cookies are cleared before /login loads (see endSessionAndSignIn),
  // and the user comes back to this page after signing in.
  setTimeout(() => {
    endSessionAndSignIn(undefined, { reason: sessionEndReason(lastRefreshFailureCode) })
  }, 100)
}

// ============================================
// CORE API CLIENT
// ============================================

/**
 * Main API client function
 *
 * Makes HTTP requests to backend API with automatic:
 * - Session through the same-origin proxy (the token stays in its cookie)
 * - Error handling
 * - Timeout management
 * - JSON serialization/deserialization
 *
 * @example
 * ```typescript
 * // GET request
 * const users = await apiClient<User[]>('/api/users')
 *
 * // POST request
 * const newUser = await apiClient<User>('/api/users', {
 *   method: 'POST',
 *   body: JSON.stringify({ name: 'John' })
 * })
 * ```
 */
export async function apiClient<T = unknown>(
  endpoint: string,
  options: ApiRequestOptions = {}
): Promise<T> {
  const {
    skipAuth = false,
    baseUrl = getApiBaseUrl(),
    timeout = DEFAULT_TIMEOUT,
    retry: _retry, // Reserved for future retry implementation
    _skipRefreshRetry = false,
    _skipStepUpRetry = false,
    _skipStaleRetry = false,
    _skipOrganizationRetry = false,
    ...fetchOptions
  } = options

  // Build full URL
  const url = endpoint.startsWith('http') ? endpoint : `${baseUrl}${endpoint}`

  // Build headers
  const headers = new Headers(fetchOptions.headers)

  // Add Content-Type if not present and body exists
  if (fetchOptions.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }

  // No Authorization header here: the access token lives in an httpOnly
  // cookie that no script reads. Browser requests go to the same-origin proxy
  // (/api/v1/[...path]/route.ts), which attaches the token from the cookie on
  // the server side.

  // CSRF: on state-changing methods, read the JS-readable csrf_token
  // cookie (set by the backend at login, HttpOnly=false so this is the
  // only surface that can fetch it) and forward it in the X-CSRF-Token
  // header. The Next.js proxy (/api/v1/[...path]/route.ts) also
  // forwards the cookie, so the backend CSRF middleware can compare
  // the two under the double-submit-cookie pattern. GET/HEAD/OPTIONS
  // are exempt on the backend side, so skip them to avoid paying the
  // cookie read on every list request.
  if (!isServer() && !headers.has('X-CSRF-Token')) {
    const method = (fetchOptions.method || 'GET').toUpperCase()
    if (method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE') {
      const csrfToken = readCSRFToken()
      if (csrfToken) {
        headers.set('X-CSRF-Token', csrfToken)
      }
    }
  }

  // The organization epoch (src/lib/tenant-epoch.ts): a tab whose session
  // moved to another organization (a switch in another tab) sends nothing
  // built from the old organization's state; reads end with their epoch.
  let epochSignal: AbortSignal | undefined
  if (!isServer()) {
    try {
      epochSignal = tenantRequestSignal(fetchOptions.method || 'GET')
    } catch (err) {
      if (isTenantChangedError(err)) {
        throw new ApiClientError('The organization changed', 'TENANT_CHANGED', 409, { url })
      }
      throw err
    }
  }

  // Create abort controller for timeout
  const controller = new AbortController()
  const timeoutId = setTimeout(() => controller.abort(), timeout)
  if (epochSignal) {
    if (epochSignal.aborted) controller.abort()
    else epochSignal.addEventListener('abort', () => controller.abort(), { once: true })
  }
  // A caller's signal (a newer search superseding this one) aborts too.
  const callerSignal = fetchOptions.signal
  if (callerSignal) {
    if (callerSignal.aborted) controller.abort()
    else callerSignal.addEventListener('abort', () => controller.abort(), { once: true })
  }

  try {
    // Make request
    // Include credentials to send cookies (important for proxy auth)
    const sentAt = Date.now()
    const response = await fetch(url, {
      ...fetchOptions,
      headers,
      signal: controller.signal,
      credentials: 'include',
    })

    clearTimeout(timeoutId)

    // Check for stale permission header (before handling response status)
    const permissionStale = response.headers.get('x-permission-stale')
    if (permissionStale === 'true') {
      devLog.log('[API Client] Permission stale header detected, triggering refresh')
      // The token carries an older permission version (a role or team change
      // since sign-in): renew it now, so the next write is not refused.
      if (!skipAuth && !isServer()) renewStaleToken()
      dispatchPermissionStaleEvent()
    }

    // Handle non-ok responses
    if (!response.ok) {
      // Remember the server's wait so search-as-you-type holds new queries.
      if (response.status === 429) noteRateLimited(response.headers.get('retry-after'))
      // Handle 401 Unauthorized - try to refresh token
      if (response.status === 401 && !_skipRefreshRetry && !skipAuth) {
        // If already redirecting, don't attempt anything
        if (isRedirectingToLogin) {
          devLog.log('[API Client] Already redirecting, skipping 401 handling')
          const error = await parseErrorResponse(response)
          throw new ApiClientError(
            error.message,
            error.code,
            error.statusCode,
            error.details,
            error.requestId
          )
        }

        const refreshed = await tryRefreshToken()
        if (refreshed) {
          // Retry the original request with new token
          return apiClient<T>(endpoint, { ...options, _skipRefreshRetry: true })
        }

        // The refresh's answer decides, never this route's 401 alone: only a
        // dead session signs the person out (refresh-failure.ts).
        handleRefreshFailure()
      }

      // Handle 403 Forbidden - user doesn't have permission
      // Note: We DON'T trigger permission refresh on 403 because:
      // 1. 403 means "authenticated but not authorized" - user identity is valid
      // 2. If user legitimately doesn't have permission, refreshing won't help
      // 3. Auto-refreshing on 403 causes infinite loops when user lacks permission
      // 4. Backend will send X-Permission-Stale header if permissions actually changed
      // Just log and let the component handle the error
      if (response.status === 403) {
        devLog.log('[API Client] 403 Forbidden - user lacks permission for:', endpoint)
        // Don't trigger permission refresh - let RouteGuard handle access denied
      }

      const error = await parseErrorResponse(response)

      // The token carries an older permission version than the server (a role
      // or team change since sign-in), so the server refused this write before
      // running it. Get a token with the current permissions and retry once.
      if (
        response.status === 409 &&
        error.code === 'permissions_stale' &&
        !_skipStaleRetry &&
        !skipAuth &&
        !isServer()
      ) {
        if (await tryRefreshToken()) {
          return apiClient<T>(endpoint, { ...options, _skipStaleRetry: true })
        }
      }

      // The session was for another organization than this page, so the web
      // server sent nothing (src/lib/page-organization.ts). Put it right once;
      // a read is then repeated, a write is left to the person.
      if (isOrganizationMismatch(error) && !isServer()) {
        const aligned = _skipOrganizationRetry ? 'failed' : await alignOrganization(sentAt)
        if (aligned === 'moved') {
          throw new ApiClientError('The organization changed', 'TENANT_CHANGED', 409, { url })
        }
        const read = isRead(fetchOptions.method)
        if (aligned === 'aligned' && read) {
          return apiClient<T>(endpoint, { ...options, _skipOrganizationRetry: true })
        }
        if (!read) notifyOrganizationMismatch()
        const message = read ? organizationMismatchReadMessage() : organizationMismatchMessage()
        throw new ApiClientError(message, error.code, 409, { read })
      }

      // No organization is open for this session: the page does not exist for
      // it. After the one refresh above has not helped, go to the account space.
      if (isTenantRequired(error) && _skipRefreshRetry && !isServer()) {
        routeToWelcomeOnce(window.location)
      }

      // A sensitive route needs a recent sign-in or step-up in this session:
      // ask the user to re-authenticate (one shared dialog), then retry the
      // original request once. Cancelling throws the original error.
      if (isStepUpRequired(error) && !_skipStepUpRetry && !skipAuth && !isServer()) {
        if (await requestStepUp(stepUpPromptOf(error.details))) {
          return apiClient<T>(endpoint, { ...options, _skipStepUpRetry: true })
        }
      }

      // The organization is suspended: one message for every refused
      // request, never the generic permission text.
      if (isOrganizationSuspended(error)) {
        notifyOrganizationSuspended()
        throw new ApiClientError(
          organizationSuspendedMessage(),
          error.code,
          error.statusCode,
          error.details
        )
      }

      // The organization's IP allowlist blocked this request. Replace the
      // server text with a message that says what happened, and toast once.
      if (isIpNotAllowed(error)) {
        notifyIpNotAllowed()
        throw new ApiClientError(
          IP_NOT_ALLOWED_MESSAGE,
          error.code,
          error.statusCode,
          error.details
        )
      }

      throw new ApiClientError(
        error.message,
        error.code,
        error.statusCode,
        error.details,
        error.requestId
      )
    }

    // Handle empty responses (204 No Content)
    if (response.status === 204) {
      return undefined as T
    }

    // Check if response has content before parsing
    const contentType = response.headers.get('content-type')
    const responseText = await response.text()

    // Log response for debugging (only in development)
    devLog.log(
      '[API Client] Response:',
      response.status,
      'Content-Type:',
      contentType,
      'Body length:',
      responseText.length
    )

    // Handle empty response body
    if (!responseText || responseText.trim() === '') {
      devLog.warn('[API Client] Empty response body from:', endpoint)
      return undefined as T
    }

    // Parse JSON response
    let data: unknown
    try {
      data = JSON.parse(responseText)
    } catch (_parseError) {
      devLog.error('[API Client] Failed to parse JSON:', responseText.substring(0, 200))
      throw new ApiClientError(
        'Invalid JSON response from server',
        'PARSE_ERROR',
        response.status,
        { responseText: responseText.substring(0, 500) }
      )
    }

    // If response is wrapped in ApiResponse, unwrap it
    if (isApiResponse(data)) {
      if (!data.success) {
        throw new ApiClientError(
          data.error?.message || 'API request failed',
          data.error?.code || 'UNKNOWN_ERROR',
          response.status,
          data.error?.details
        )
      }
      return data.data as T
    }

    return data as T
  } catch (error) {
    clearTimeout(timeoutId)

    // Re-throw ApiClientError without logging — callers are responsible
    // for handling HTTP errors (404, 403, etc.) appropriately.
    if (error instanceof ApiClientError) {
      throw error
    }

    // Log only unexpected errors (network, timeout, parse) in development
    devLog.error('[API Client] Unexpected error:', error)

    // A read of an organization this tab has left: not a timeout.
    if (epochSignal?.aborted) {
      throw new ApiClientError('The organization changed', 'TENANT_CHANGED', 409, { url })
    }

    // Handle timeout
    if (error instanceof Error && error.name === 'AbortError') {
      throw new ApiClientError('Request timeout', 'TIMEOUT', 408, { timeout, url })
    }

    // Handle network errors
    if (error instanceof TypeError) {
      throw new ApiClientError(networkErrorText(), 'NETWORK_ERROR', 0, {
        originalError: error.message,
      })
    }

    // Handle unknown errors - preserve original error message if available
    const errorMessage = error instanceof Error ? error.message : 'An unexpected error occurred'
    throw new ApiClientError(errorMessage, 'UNKNOWN_ERROR', 500, { originalError: error })
  }
}

/** The sentence of a lost connection, in the page's language: some places print an error's message as it is. */
function networkErrorText(): string {
  return documentTranslate()(
    'errors.network',
    'Could not reach the server. Check your connection and try again.'
  )
}

/** The request id an error body carries, when it is a plain string. */
function requestIdOf(body: unknown): string | undefined {
  const id = (body as { request_id?: unknown } | null)?.request_id
  return typeof id === 'string' && id.length <= 128 ? id : undefined
}

/**
 * Parse error response from backend
 */
async function parseErrorResponse(response: Response): Promise<ApiError> {
  const contentType = response.headers.get('content-type')
  const rawHeaderId = response.headers.get('x-request-id')
  const headerRequestId = rawHeaderId && rawHeaderId.length <= 128 ? rawHeaderId : undefined

  // Try to parse JSON error response
  if (contentType?.includes('application/json')) {
    try {
      const data = await response.json()

      // Backend returned ApiResponse format with nested error object
      if (data.error && typeof data.error === 'object') {
        return {
          code: data.error.code || 'UNKNOWN_ERROR',
          message: data.error.message || response.statusText,
          details: data.error.details,
          statusCode: response.status,
          requestId: requestIdOf(data.error) ?? requestIdOf(data) ?? headerRequestId,
        }
      }

      // Backend returned apierror format: { error: "CODE", code: "CODE", message: "..." }
      if (data.message) {
        return {
          code: data.code || data.error || 'UNKNOWN_ERROR',
          message: data.message,
          details: data.details,
          statusCode: response.status,
          requestId: requestIdOf(data) ?? headerRequestId,
        }
      }

      // Unknown JSON format
      return {
        code: 'UNKNOWN_ERROR',
        message: response.statusText || 'Unknown error',
        details: data,
        statusCode: response.status,
      }
    } catch {
      // JSON parsing failed
    }
  }

  // Fallback to status text
  return {
    code: `HTTP_${response.status}`,
    message: response.statusText || 'HTTP error',
    statusCode: response.status,
    requestId: headerRequestId,
  }
}

/**
 * Check if response is ApiResponse format
 */
function isApiResponse<T>(data: unknown): data is ApiResponse<T> {
  return (
    typeof data === 'object' &&
    data !== null &&
    'success' in data &&
    typeof (data as ApiResponse).success === 'boolean'
  )
}

// ============================================
// CONVENIENCE METHODS
// ============================================

/**
 * GET request
 */
export async function get<T = unknown>(endpoint: string, options?: ApiRequestOptions): Promise<T> {
  const run = () =>
    apiClient<T>(endpoint, {
      ...options,
      method: 'GET',
    })
  // Only a plain GET (no per-call headers, signal or other options) depends on
  // the URL alone, so only that one may share an identical request in flight.
  if (options && Object.keys(options).length > 0) return run()
  return coalesceGet<T>(endpoint, run)
}

/**
 * POST request
 */
export async function post<T = unknown>(
  endpoint: string,
  data?: unknown,
  options?: ApiRequestOptions
): Promise<T> {
  return apiClient<T>(endpoint, {
    ...options,
    method: 'POST',
    body: data ? JSON.stringify(data) : undefined,
  })
}

/**
 * PUT request
 */
export async function put<T = unknown>(
  endpoint: string,
  data?: unknown,
  options?: ApiRequestOptions
): Promise<T> {
  return apiClient<T>(endpoint, {
    ...options,
    method: 'PUT',
    body: data ? JSON.stringify(data) : undefined,
  })
}

/**
 * PATCH request
 */
export async function patch<T = unknown>(
  endpoint: string,
  data?: unknown,
  options?: ApiRequestOptions
): Promise<T> {
  return apiClient<T>(endpoint, {
    ...options,
    method: 'PATCH',
    body: data ? JSON.stringify(data) : undefined,
  })
}

/**
 * DELETE request
 * Supports optional body for DELETE requests that require a request body
 */
export async function del<T = unknown>(
  endpoint: string,
  data?: unknown,
  options?: ApiRequestOptions
): Promise<T> {
  return apiClient<T>(endpoint, {
    ...options,
    method: 'DELETE',
    body: data ? JSON.stringify(data) : undefined,
  })
}

// ============================================
// FILE UPLOAD
// ============================================

/**
 * Upload file to backend
 *
 * @example
 * ```typescript
 * const file = document.getElementById('file').files[0]
 * const response = await uploadFile('/api/files', file, {
 *   onProgress: (progress) => console.log(`${progress.percentage}%`)
 * })
 * ```
 */
export async function uploadFile<T = unknown>(
  endpoint: string,
  file: File,
  options?: ApiRequestOptions & {
    onProgress?: (progress: { loaded: number; total: number; percentage: number }) => void
  }
): Promise<T> {
  const { onProgress, ...requestOptions } = options || {}
  // Note: requestOptions reserved for future XHR config options
  void requestOptions

  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    const formData = new FormData()
    formData.append('file', file)

    // Same-origin proxy: it attaches the session token from the httpOnly
    // cookie on the server side (and streams the large import bodies).
    const baseUrl = getApiBaseUrl()
    const url = endpoint.startsWith('http') ? endpoint : `${baseUrl}${endpoint}`

    // Setup request
    xhr.open('POST', url)

    // XHR does not go through the fetch wrappers (src/lib/csrf-client.ts,
    // src/lib/page-organization.ts).
    const csrfToken = readCSRFToken()
    if (csrfToken) {
      xhr.setRequestHeader('X-CSRF-Token', csrfToken)
    }
    for (const [k, v] of Object.entries(pageOrganizationHeaders())) xhr.setRequestHeader(k, v)

    // Progress handler
    if (onProgress) {
      xhr.upload.addEventListener('progress', (e) => {
        if (e.lengthComputable) {
          onProgress({
            loaded: e.loaded,
            total: e.total,
            percentage: Math.round((e.loaded / e.total) * 100),
          })
        }
      })
    }

    // Success handler
    xhr.addEventListener('load', () => {
      if (xhr.status >= 200 && xhr.status < 300) {
        try {
          const data = JSON.parse(xhr.responseText)
          resolve(data as T)
        } catch {
          resolve(xhr.responseText as T)
        }
      } else {
        reject(
          new ApiClientError('File upload failed', 'UPLOAD_FAILED', xhr.status, {
            statusText: xhr.statusText,
          })
        )
      }
    })

    // Error handler
    xhr.addEventListener('error', () => {
      reject(new ApiClientError(networkErrorText(), 'NETWORK_ERROR', 0))
    })

    // Send request
    xhr.send(formData)
  })
}

// ============================================
// UTILITIES
// ============================================

/**
 * Build query string from object
 *
 * @example
 * ```typescript
 * buildQueryString({ page: 1, search: 'test' })
 * // Returns: "?page=1&search=test"
 * ```
 */
export function buildQueryString(params: Record<string, unknown>): string {
  const searchParams = new URLSearchParams()

  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== '') {
      searchParams.append(key, String(value))
    }
  })

  const queryString = searchParams.toString()
  return queryString ? `?${queryString}` : ''
}

/**
 * Check if the user is signed in (the store holds an unexpired session).
 */
export function isAuthenticated(): boolean {
  return useAuthStore.getState().isAuthenticated()
}

// ============================================
// SWR FETCHERS
// ============================================

/**
 * SWR-compatible fetcher function
 * Automatically handles auth and error responses
 *
 * @example
 * ```typescript
 * const { data } = useSWR('/api/users', fetcher)
 * ```
 */
export async function fetcher<T = unknown>(url: string): Promise<T> {
  return get<T>(url)
}

/**
 * SWR-compatible fetcher with custom options
 * Use for requests that need custom headers or method
 *
 * @example
 * ```typescript
 * const { data } = useSWR('/api/users', (url) =>
 *   fetcherWithOptions(url, { headers: { 'X-Custom': 'value' } })
 * )
 * ```
 */
export async function fetcherWithOptions<T = unknown>(
  url: string,
  options?: ApiRequestOptions
): Promise<T> {
  return apiClient<T>(url, options)
}
