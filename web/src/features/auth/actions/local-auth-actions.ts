/**
 * Local Auth Server Actions
 *
 * Server-side actions for local authentication (email/password)
 * - Handles registration, login, logout
 * - Manages token storage in HttpOnly cookies
 * - Token refresh and validation
 * - Password reset flow
 */

'use server'

import { cookies } from 'next/headers'
import {
  MAX_MFA_SETUP_TOKEN_LENGTH,
  MFA_SETUP_MAX_AGE_SECONDS,
  mfaSetupCookieName,
} from '@/features/auth/lib/mfa-setup-cookie'
import {
  keepSignInDeviceCookie,
  signInDeviceHeaders,
} from '@/features/auth/lib/sign-in-device-cookie'
import { MFA_CHALLENGE_COOKIE } from '@/features/auth/lib/oauth-cookies'
import { redirect } from 'next/navigation'

import { env } from '@/lib/env'
import { supportedLocales } from '@/lib/i18n'
import { LOCALE_COOKIE } from '@/lib/middleware/i18n'
import { validateRedirectUrl } from '@/lib/redirect'
import { setServerCookie, removeServerCookie } from '@/lib/cookies-server'
import { devLog } from '@/lib/logger'
import { isAuthErrorCode, SERVICE_UNAVAILABLE } from '@/features/auth/lib/auth-error-codes'
import { clearSessionCookies, endApiSession } from '@/features/auth/lib/end-session'
import { authEndpoints } from '@/lib/api/endpoints'
import { browserContextHeaders } from '@/lib/api/browser-context-headers'
import {
  clearAccountOnlyMarker,
  requestAccountToken,
  storeAccountSession,
} from '@/features/auth/lib/account-session'
import { pendingTenantsFromSignIn } from '@/features/auth/lib/sign-in-landing'

import type { AuthSuccessResponse, AuthErrorResponse } from '../schemas/auth.schema'

// ============================================
// TYPES
// ============================================

export interface LocalUser {
  id: string
  email: string
  name: string
  roles: string[]
  emailVerified: boolean
  authProvider: 'local' | 'google' | 'github' | 'microsoft'
}

export interface LoginInput {
  email: string
  password: string
  /** Required after repeated failed sign-ins from the same address. */
  captchaToken?: string
}

// Tenant info returned from login
export interface LoginTenant {
  id: string
  slug: string
  name: string
  role: string
  /** The organization itself is suspended by the platform operator. */
  organization_suspended?: boolean
  /** An owner scheduled the organization's deletion for this time. */
  deletion_due_at?: string
}

export interface RegisterInput {
  email: string
  password: string
  firstName: string
  lastName: string
  // Optional invitation token: when the user reaches /register from
  // an invitation link, the form forwards the token here so the
  // backend can resolve the target tenant and apply that tenant's
  // email-verification rule (instead of the platform default).
  invitationToken?: string
  /** Turnstile token when the server requires a CAPTCHA. */
  captchaToken?: string
}

export interface TokenResponse {
  access_token: string
  refresh_token: string
  expires_in: number
  token_type: string
  user: LocalUser
}

// Login response from backend (no access_token, only tenants).
// S-3: refresh_token is delivered via Set-Cookie, not the JSON body — it is
// kept here as optional only for backward compatibility with older backends.
export interface LoginBackendResponse {
  refresh_token?: string
  token_type: string
  expires_in: number
  user: {
    id: string
    email: string
    name: string
    /** The account's saved preferences (empty: not set). */
    theme?: string
    language?: string
  }
  tenants: Array<{
    id: string
    slug: string
    name: string
    role: string
  }>
  // Suspended memberships — non-empty when this user has tenants where
  // their access has been paused. They are NOT selectable; the field
  // exists so the UI can tell the user "your access to X is suspended"
  // instead of bouncing them into create-team onboarding.
  suspended_tenants?: LoginTenant[]
  // Present only on the response that completes a forced 2FA enrollment.
  recovery_codes?: string[]
}

// Returned by /auth/login instead of a session when a second factor is
// needed. mfa_token is not an access token; it only works on /auth/mfa/*.
export interface MfaChallengeBackendResponse {
  mfa_required: true
  mfa_token: string
  mfa_purpose: MfaPurpose
  expires_in: number
  /** Organizations that require the second factor (enroll challenges). */
  mfa_orgs?: string[]
}

export type MfaPurpose = 'verify' | 'enroll'

// Token exchange response (tenant-scoped access token)
export interface TokenExchangeResponse {
  access_token: string
  refresh_token?: string
  expires_in: number
  tenant_id: string
  tenant_slug: string
  role: string
}

// Login result with tenant selection support
export interface LoginResult {
  success: boolean
  user?: LocalUser
  error?: string
  /** The API's error code, e.g. CAPTCHA_REQUIRED. */
  code?: string
  /**
   * ACCOUNT_LOCKED after the password was right (the second-factor step): when
   * the lock ends (RFC 3339). The password step never says "locked".
   */
  lockedUntil?: string
  /** The API's HTTP status when it refused the call; 0 when it did not answer. */
  status?: number
  /** The API's Retry-After header (seconds or an HTTP date) on a refusal. */
  retryAfter?: string
  message?: string
  // Multi-tenant selection
  requiresTenantSelection?: boolean
  tenants?: LoginTenant[]
  // Memberships the user has but cannot use because they're suspended.
  // The login form surfaces this so the user knows why they have no
  // accessible team, instead of being routed to create-team onboarding.
  suspendedTenants?: LoginTenant[]
  // Organizations this user owns that are scheduled for deletion: the form
  // offers to cancel before going on.
  pendingDeletion?: LoginTenant[]
  // The password was right but a second factor is needed. No session exists
  // yet: the form shows the code step (verify) or the setup step (enroll).
  mfaRequired?: boolean
  mfaPurpose?: MfaPurpose
  /** Names of the organizations that require the second factor. */
  mfaOrgs?: string[]
  // Set once, after a forced 2FA enrollment completes the login.
  recoveryCodes?: string[]
}

export interface SessionMfaStart {
  success: boolean
  purpose?: MfaPurpose
  orgs?: string[]
  /** The session itself is gone (401): only a new sign-in helps. */
  sessionExpired?: boolean
  /** Enrollment needs a recent password sign-in (403 REAUTH_REQUIRED). */
  reauthRequired?: boolean
  error?: string
  /** The API's error code, so the page can show its own words for it. */
  code?: string
}

export interface MfaEnrollmentStart {
  success: boolean
  secret?: string
  otpauthUri?: string
  error?: string
  code?: string
  retryAfter?: string
}

// ============================================
// HELPER FUNCTIONS
// ============================================

// NOTE: Permissions are NOT stored in cookies anymore (too large, > 4KB limit)
// Frontend fetches permissions via /api/v1/me/permissions API instead

/**
 * Extract the refresh-token value from a backend response's `Set-Cookie`
 * header.
 *
 * The S-3 hardening returns refresh tokens via `Set-Cookie` ONLY (never in the
 * JSON body). Because the UI talks to the backend server-to-server, that
 * Set-Cookie never reaches the browser on its own — the server action must
 * read it here, then (a) re-set it as a browser-scoped cookie and (b) forward
 * the value into the follow-up token-exchange / refresh calls.
 */
function extractRefreshFromSetCookie(response: Response): string | undefined {
  const cookieName = env.auth.refreshCookieName
  const headers = response.headers as Headers & { getSetCookie?: () => string[] }
  const setCookies =
    typeof headers.getSetCookie === 'function'
      ? headers.getSetCookie()
      : // Fallback: a single comma-joined header. Splitting on every comma is
        // unsafe (Expires dates contain commas), so only use it when there is
        // no comma-separated date — good enough for the single refresh cookie.
        (headers.get('set-cookie')?.split(/,(?=[^;]+?=)/) ?? [])

  for (const raw of setCookies) {
    const firstPair = raw.split(';', 1)[0] ?? ''
    const eq = firstPair.indexOf('=')
    if (eq === -1) continue
    if (firstPair.slice(0, eq).trim() !== cookieName) continue
    const value = firstPair.slice(eq + 1).trim()
    if (!value) return undefined // cleared cookie (logout/expiry)
    try {
      return decodeURIComponent(value)
    } catch {
      return value
    }
  }
  return undefined
}

/** An API that takes a sign-in step but does not answer in time counts as not available. */
const SIGN_IN_TIMEOUT_MS = 30_000

async function backendFetch<T>(endpoint: string, options: RequestInit = {}): Promise<T> {
  const { data } = await backendFetchWithMeta<T>(endpoint, options)
  return data
}

/**
 * Like {@link backendFetch} but also returns the rotated refresh token read
 * from the response `Set-Cookie` header (S-3: refresh tokens are cookie-only).
 */
async function backendFetchWithMeta<T>(
  endpoint: string,
  options: RequestInit = {}
): Promise<{ data: T; refreshToken?: string }> {
  const url = `${env.api.url}${endpoint}`

  let response: Response
  try {
    response = await fetch(url, {
      ...options,
      headers: {
        'Content-Type': 'application/json',
        ...(await browserContextHeaders()),
        ...options.headers,
      },
    })
  } catch (cause) {
    // No answer from the API: status 0, so a caller can tell it from a refusal.
    const err = new Error(cause instanceof Error ? cause.message : 'Request failed')
    ;(err as Error & { status?: number }).status = 0
    throw err
  }

  if (!response.ok) {
    const errorData = await response.json().catch(() => ({ message: response.statusText }))
    const err = new Error(errorData.message || errorData.error || `HTTP ${response.status}`)
    if (typeof errorData.code === 'string') (err as Error & { code?: string }).code = errorData.code
    const until = errorData.details?.params?.until
    if (typeof until === 'string') (err as Error & { lockedUntil?: string }).lockedUntil = until
    ;(err as Error & { status?: number }).status = response.status
    const retryAfter = response.headers.get('Retry-After')
    if (retryAfter) (err as Error & { retryAfter?: string }).retryAfter = retryAfter
    throw err
  }

  const refreshToken = extractRefreshFromSetCookie(response)
  await keepSignInDeviceCookie(response)
  const data = (await response.json()) as T
  return { data, refreshToken }
}

// ============================================
// REGISTER
// ============================================

/**
 * Register a new user with email and password
 */
export async function registerAction(
  input: RegisterInput
): Promise<AuthSuccessResponse<LocalUser> | AuthErrorResponse> {
  try {
    // Combine firstName and lastName into name (backend expects single "name" field)
    const name = `${input.firstName} ${input.lastName}`.trim()

    const data = await backendFetch<{ id: string; email: string; name: string; message: string }>(
      authEndpoints.register(),
      {
        method: 'POST',
        body: JSON.stringify({
          email: input.email,
          password: input.password,
          name: name,
          // Forward the invitation token if the form picked one up from
          // the URL — backend uses it to apply the inviting tenant's
          // email-verification rule instead of the platform default.
          ...(input.invitationToken ? { invitation_token: input.invitationToken } : {}),
          ...(input.captchaToken ? { captcha_token: input.captchaToken } : {}),
        }),
      }
    )

    // Backend returns: { id, email, name, requires_verification, message }
    const user: LocalUser = {
      id: data.id,
      email: data.email,
      name: data.name,
      roles: [],
      emailVerified: false,
      authProvider: 'local',
    }

    return {
      success: true,
      data: user,
      message:
        data.message || 'Registration successful. Please check your email to verify your account.',
    }
  } catch (error) {
    console.error('Registration error:', error)
    return {
      success: false,
      error: error instanceof Error ? error.message : 'Registration failed',
      code: (error as { code?: unknown } | null)?.code as string | undefined,
      ...(typeof (error as { retryAfter?: unknown } | null)?.retryAfter === 'string'
        ? { retryAfter: (error as { retryAfter: string }).retryAfter }
        : {}),
    }
  }
}

// ============================================
// LOGIN
// ============================================

/**
 * Login with email and password
 *
 * Flow:
 * 1. Call /api/v1/auth/login → get refresh_token + tenants list
 * 2. Store refresh_token in httpOnly cookie
 * 3. If user has 1 tenant → auto-select and exchange token
 * 4. If user has > 1 tenant → return tenants list for selection
 * 5. If user has 0 tenants → return success but no tenant
 */
export async function loginAction(input: LoginInput): Promise<LoginResult> {
  try {
    // Step 1: Login - get refresh token and tenant list.
    //
    // S-3: the backend returns the refresh token via Set-Cookie only (not in
    // the JSON body), so read it from the response header. Fall back to the
    // body for backward compatibility with older backends.
    const { data, refreshToken: loginRefreshFromCookie } = await backendFetchWithMeta<
      LoginBackendResponse | MfaChallengeBackendResponse
    >(authEndpoints.login(), {
      method: 'POST',
      headers: await signInDeviceHeaders(),
      signal: AbortSignal.timeout(SIGN_IN_TIMEOUT_MS),
      body: JSON.stringify({
        email: input.email,
        password: input.password,
        ...(input.captchaToken ? { captcha_token: input.captchaToken } : {}),
      }),
    })

    // Second factor needed: keep the challenge in an httpOnly cookie (the
    // browser script never sees it) and let the form ask for the code.
    if ('mfa_required' in data && data.mfa_required) {
      await setServerCookie(MFA_CHALLENGE_COOKIE, data.mfa_token, {
        httpOnly: true,
        secure: process.env.SECURE_COOKIES !== 'false',
        sameSite: 'strict',
        maxAge: Math.max(1, data.expires_in || 300),
        path: '/',
      })
      return {
        success: true,
        mfaRequired: true,
        mfaPurpose: data.mfa_purpose,
        mfaOrgs: data.mfa_orgs,
      }
    }

    return await completeLogin(data as LoginBackendResponse, loginRefreshFromCookie)
  } catch (error) {
    console.error('Login error:', error)
    return {
      success: false,
      error: error instanceof Error ? error.message : 'Login failed',
      code: signInRefusal(error),
      retryAfter: errorRetryAfter(error),
    }
  }
}

/**
 * Finish a login once the backend has issued the session (password only, or
 * password + second factor): store the refresh token and pick the tenant.
 */
async function completeLogin(
  loginData: LoginBackendResponse,
  loginRefreshFromCookie: string | undefined
): Promise<LoginResult> {
  const result = await completeLoginTenants(loginData, loginRefreshFromCookie)
  // An owner of an organization waiting for deletion is offered to cancel
  // it whatever else happens next.
  const pendingDeletion = (loginData.suspended_tenants ?? []).filter(
    (t) => t.deletion_due_at && t.role === 'owner'
  )
  return pendingDeletion.length > 0 ? { ...result, pendingDeletion } : result
}

async function completeLoginTenants(
  loginData: LoginBackendResponse,
  loginRefreshFromCookie: string | undefined
): Promise<LoginResult> {
  const refreshToken = loginRefreshFromCookie || loginData.refresh_token
  if (!refreshToken) {
    throw new Error('Login response did not include a refresh token')
  }

  // Store refresh token in httpOnly cookie
  await setServerCookie(env.auth.refreshCookieName, refreshToken, {
    httpOnly: true,
    secure: process.env.SECURE_COOKIES !== 'false',
    sameSite: 'lax',
    maxAge: loginData.expires_in || 7 * 24 * 60 * 60, // Default 7 days
    path: '/',
  })

  // The account's saved language opens the very first page (one setting for
  // every browser; the app shell applies the theme).
  if (
    loginData.user.language &&
    (supportedLocales as readonly string[]).includes(loginData.user.language)
  ) {
    await setServerCookie(LOCALE_COOKIE, loginData.user.language, {
      httpOnly: false,
      secure: process.env.SECURE_COOKIES !== 'false',
      sameSite: 'lax',
      maxAge: 365 * 24 * 60 * 60,
      path: '/',
    })
  }

  // Build user response
  const user: LocalUser = {
    id: loginData.user.id,
    email: loginData.user.email,
    name: loginData.user.name,
    roles: [],
    emailVerified: true, // Assume verified if can login
    authProvider: 'local',
  }

  // Case 1: No tenants - user needs to create or join a team.
  if (!loginData.tenants || loginData.tenants.length === 0) {
    // Sub-case 1a: user has only suspended memberships. Don't bounce
    // them to onboarding — tell them why they have no team. The login
    // form renders the message and stays on /login.
    if (loginData.suspended_tenants && loginData.suspended_tenants.length > 0) {
      devLog.log('[Login] User has only suspended memberships:', loginData.suspended_tenants.length)
      // Every one of them is an organization the platform operator
      // suspended: the form shows that message (translated) from the code.
      if (loginData.suspended_tenants.every((t) => t.organization_suspended)) {
        return {
          success: false,
          user,
          code: 'ORGANIZATION_SUSPENDED',
          error: 'This organization is suspended',
          suspendedTenants: loginData.suspended_tenants,
        }
      }
      // The words come from the code in the person's language; the
      // organizations are in suspendedTenants for a form that lists them.
      return {
        success: false,
        user,
        code: 'MEMBERSHIP_SUSPENDED',
        error: 'Membership suspended',
        suspendedTenants: loginData.suspended_tenants,
      }
    }

    devLog.log('[Login] No tenants found for user - user needs to create or join a team')

    // Store user info for the Create Team page to use as suggested name
    await setServerCookie(
      env.cookies.userInfo,
      JSON.stringify({
        id: user.id,
        email: user.email,
        name: user.name,
      }),
      {
        httpOnly: false, // Frontend needs to read this
        secure: process.env.SECURE_COOKIES !== 'false',
        sameSite: 'lax',
        maxAge: 5 * 60, // 5 minutes - short lived, only needed for initial team creation
        path: '/',
      }
    )

    // No organization to open: an account-only access token puts the person in
    // the account space (/account/organizations). If it cannot be had now, that page asks again.
    const account = await requestAccountToken(refreshToken)
    if (account.ok) await storeAccountSession(account)

    return {
      success: true,
      user,
      message: 'Login successful. Please create or join a team.',
      requiresTenantSelection: false,
      tenants: [],
    }
  }

  // Case 2: Multiple tenants - require user to select
  if (loginData.tenants.length > 1) {
    devLog.log('[Login] Multiple tenants found:', loginData.tenants.length, '- requiring selection')

    // Store tenants in cookie for the selection page.
    //
    // TTL: 1 hour. The previous value (5 minutes) was the cause of a UX
    // bug where users who walked away from /select-tenant for a few minutes
    // came back to find themselves bounced through /login → /onboarding/
    // create-team — the system thought they had no tenants because this
    // cookie expired. The cookie carries no secrets (just a list of
    // tenant names/ids the user already belongs to), so a longer TTL has
    // no security cost. /login also falls back to a server-side API call
    // when this cookie is missing as a defence-in-depth.
    // An organization a platform administrator suspended is listed too,
    // marked: the picker shows the same list as when it is opened later.
    const pickerTenants = pendingTenantsFromSignIn(loginData.tenants, loginData.suspended_tenants)
    await setServerCookie(env.cookies.pendingTenants, JSON.stringify(pickerTenants), {
      httpOnly: false, // Client needs to read this
      secure: process.env.SECURE_COOKIES !== 'false',
      sameSite: 'lax',
      maxAge: 60 * 60, // 1 hour
      path: '/',
    })

    return {
      success: true,
      user,
      message: 'Please select a team to continue.',
      requiresTenantSelection: true,
      tenants: loginData.tenants,
    }
  }

  // Case 3: Single tenant - auto-select
  const firstTenant = loginData.tenants[0]
  devLog.log('[Login] Single tenant found, auto-selecting:', firstTenant.id, firstTenant.slug)

  try {
    const { data: tokenData, refreshToken: rotatedRefresh } =
      await backendFetchWithMeta<TokenExchangeResponse>(authEndpoints.token(), {
        method: 'POST',
        signal: AbortSignal.timeout(SIGN_IN_TIMEOUT_MS),
        body: JSON.stringify({
          refresh_token: refreshToken,
          tenant_id: firstTenant.id,
        }),
      })
    devLog.log('[Login] Token exchange successful, got access_token:', !!tokenData.access_token)

    // Store access token in httpOnly cookie
    devLog.log(
      '[Login] Setting access token cookie:',
      env.auth.cookieName,
      'token length:',
      tokenData.access_token.length
    )
    await setServerCookie(env.auth.cookieName, tokenData.access_token, {
      httpOnly: true,
      secure: process.env.SECURE_COOKIES !== 'false',
      sameSite: 'lax',
      maxAge: tokenData.expires_in || 900, // Default 15 minutes
      path: '/',
    })
    devLog.log('[Login] Access token cookie SET successfully:', env.auth.cookieName)

    // Update refresh token if rotated. ExchangeToken rotates the refresh
    // token and returns the new one via Set-Cookie (S-3); fall back to the
    // body for older backends.
    const newRefresh = rotatedRefresh || tokenData.refresh_token
    if (newRefresh) {
      await setServerCookie(env.auth.refreshCookieName, newRefresh, {
        httpOnly: true,
        secure: process.env.SECURE_COOKIES !== 'false',
        sameSite: 'lax',
        maxAge: 7 * 24 * 60 * 60, // 7 days
        path: '/',
      })
      devLog.log('[Login] Refresh token cookie updated')
    }

    // Store current tenant info in a separate cookie for reference
    await setServerCookie(
      env.cookies.tenant,
      JSON.stringify({
        id: tokenData.tenant_id,
        slug: tokenData.tenant_slug,
        name: firstTenant.name,
        role: tokenData.role,
      }),
      {
        httpOnly: false, // Can be read by client
        secure: process.env.SECURE_COOKIES !== 'false',
        sameSite: 'lax',
        maxAge: 7 * 24 * 60 * 60,
        path: '/',
      }
    )
    devLog.log('[Login] Tenant cookie set:', tokenData.tenant_slug, firstTenant.name)
    // NOTE: Permissions fetched via /api/v1/me/permissions API (not stored in cookie)
  } catch (tokenError) {
    devLog.error('[Login] Token exchange FAILED:', tokenError)
    const { status } = (tokenError ?? {}) as { status?: unknown }
    throw Object.assign(
      new Error(
        `Login succeeded but token exchange failed: ${tokenError instanceof Error ? tokenError.message : 'Unknown error'}`
      ),
      { status }
    )
  }

  return {
    success: true,
    user,
    message: 'Login successful',
    requiresTenantSelection: false,
  }
}

// ============================================
// TWO-FACTOR LOGIN STEP
// ============================================

async function readMfaChallenge(): Promise<string | undefined> {
  const cookieStore = await cookies()
  return cookieStore.get(MFA_CHALLENGE_COOKIE)?.value
}

/** The API's error code carried on a thrown backend error. */
function errorCode(error: unknown): string | undefined {
  const code = (error as { code?: unknown } | null)?.code
  return typeof code === 'string' ? code : undefined
}

/**
 * The code of a refused sign-in step. No answer from the API (down, restarting,
 * too slow) is not a refusal: it gets a code of its own, so nobody takes it for
 * a wrong password. A code the API gave for this sign-in always wins.
 */
function signInRefusal(error: unknown): string | undefined {
  const code = errorCode(error)
  if (isAuthErrorCode(code)) return code
  const { status, name } = (error ?? {}) as { status?: unknown; name?: unknown }
  const noAnswer = status === 0 || status === 502 || status === 503 || status === 504
  return noAnswer || name === 'TimeoutError' ? SERVICE_UNAVAILABLE : code
}

/** The Retry-After carried on a thrown backend error. */
function errorRetryAfter(error: unknown): string | undefined {
  const value = (error as { retryAfter?: unknown } | null)?.retryAfter
  return typeof value === 'string' ? value : undefined
}

/** When a lockout the person already knows about ends (ACCOUNT_LOCKED only). */
function errorLockedUntil(error: unknown): string | undefined {
  const until = (error as { lockedUntil?: unknown } | null)?.lockedUntil
  return typeof until === 'string' ? until : undefined
}

// i18n-ok: sent with code MFA_CHALLENGE_INVALID; the sign-in page shows the catalog text for that code
const MFA_EXPIRED_MESSAGE = 'Your sign-in expired. Please enter your password again.'

/**
 * Second login step: check an authenticator code or a backup code against
 * the challenge from loginAction, then finish the login.
 */
export async function verifyMfaAction(input: {
  code?: string
  recoveryCode?: string
}): Promise<LoginResult> {
  const token = await readMfaChallenge()
  if (!token) {
    return {
      success: false,
      code: 'MFA_CHALLENGE_INVALID',
      error: MFA_EXPIRED_MESSAGE,
      mfaRequired: false,
    }
  }
  try {
    const { data, refreshToken } = await backendFetchWithMeta<LoginBackendResponse>(
      authEndpoints.mfaVerify(),
      {
        method: 'POST',
        headers: await signInDeviceHeaders(),
        signal: AbortSignal.timeout(SIGN_IN_TIMEOUT_MS),
        body: JSON.stringify({
          mfa_token: token,
          ...(input.recoveryCode
            ? { recovery_code: input.recoveryCode.trim() }
            : { code: (input.code ?? '').replace(/\s/g, '') }),
        }),
      }
    )
    await removeServerCookie(MFA_CHALLENGE_COOKIE)
    return await completeLogin(data, refreshToken)
  } catch (error) {
    return {
      success: false,
      error: error instanceof Error ? error.message : 'Verification failed',
      code: signInRefusal(error),
      lockedUntil: errorLockedUntil(error),
      retryAfter: errorRetryAfter(error),
    }
  }
}

/**
 * The person is signed in (refresh-token cookie) but an organization's 2FA
 * policy holds the session back, for example right after accepting an
 * invitation or when a token refresh is refused. Ask the API for the
 * enrollment (or verify) challenge, keep it in the same httpOnly cookie the
 * login uses, and let MfaStep run the rest.
 */
export async function startSessionMfaAction(): Promise<SessionMfaStart> {
  try {
    const cookieStore = await cookies()
    const refreshToken = cookieStore.get(env.auth.refreshCookieName)?.value
    if (!refreshToken) {
      return { success: false, sessionExpired: true, error: 'Your session expired.' }
    }
    // Server-to-server: the refresh token goes in the body (a cookie would
    // need the browser's CSRF pair).
    const response = await fetch(`${env.api.url}${authEndpoints.mfaEnrollSession()}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refresh_token: refreshToken }),
    })
    const body = (await response
      .json()
      .catch(() => ({}))) as Partial<MfaChallengeBackendResponse> & {
      message?: string
      code?: string
    }
    if (response.status === 401) {
      return { success: false, sessionExpired: true, error: body.message }
    }
    if (response.status === 403 && body.code === 'REAUTH_REQUIRED') {
      return { success: false, reauthRequired: true, error: body.message }
    }
    if (!response.ok || !body.mfa_token || !body.mfa_purpose) {
      return {
        success: false,
        error: body.message || `HTTP ${response.status}`,
        code: body.code || (response.status === 429 ? 'RATE_LIMIT_EXCEEDED' : undefined),
      }
    }
    await setServerCookie(MFA_CHALLENGE_COOKIE, body.mfa_token, {
      httpOnly: true,
      secure: process.env.SECURE_COOKIES !== 'false',
      sameSite: 'strict',
      maxAge: Math.max(1, body.expires_in || 300),
      path: '/',
    })
    return { success: true, purpose: body.mfa_purpose, orgs: body.mfa_orgs }
  } catch (error) {
    return {
      success: false,
      error: error instanceof Error ? error.message : 'Could not start two-factor setup',
    }
  }
}

/**
 * Forced enrollment (the organization requires 2FA): get the secret for the
 * authenticator app. The setup token stays between this server and the
 * browser's httpOnly cookie: with it the same browser gets the same secret
 * again after a page load or a new sign-in. The page never sees it.
 */
export async function startMfaEnrollmentAction(): Promise<MfaEnrollmentStart> {
  const token = await readMfaChallenge()
  if (!token) {
    return { success: false, code: 'MFA_CHALLENGE_INVALID', error: MFA_EXPIRED_MESSAGE }
  }
  try {
    const known = (await cookies()).get(mfaSetupCookieName())?.value
    const data = await backendFetch<{
      secret: string
      otpauth_uri: string
      setup_token?: string
    }>(authEndpoints.mfaEnrollStart(), {
      method: 'POST',
      body: JSON.stringify({
        mfa_token: token,
        ...(known && known.length <= MAX_MFA_SETUP_TOKEN_LENGTH ? { setup_token: known } : {}),
      }),
    })
    if (data.setup_token && data.setup_token.length <= MAX_MFA_SETUP_TOKEN_LENGTH) {
      await setServerCookie(mfaSetupCookieName(), data.setup_token, {
        httpOnly: true,
        secure: process.env.SECURE_COOKIES !== 'false',
        sameSite: 'strict',
        maxAge: MFA_SETUP_MAX_AGE_SECONDS,
        path: '/',
      })
    }
    return { success: true, secret: data.secret, otpauthUri: data.otpauth_uri }
  } catch (error) {
    return {
      success: false,
      error: error instanceof Error ? error.message : 'Could not start two-factor setup',
      code: signInRefusal(error),
      retryAfter: errorRetryAfter(error),
    }
  }
}

/**
 * Forced enrollment: confirm the authenticator with a code. Turns 2FA on and
 * returns the backup codes (shown once).
 *
 * The session the API just issued is NOT installed yet: setting the auth
 * cookies here would make the /login page redirect into the app on its next
 * render, before the user has seen the backup codes. It is parked in a
 * short-lived httpOnly cookie that /login ignores, and
 * finishMfaEnrollmentAction installs it when the user continues.
 */
export async function confirmMfaEnrollmentAction(code: string): Promise<LoginResult> {
  const token = await readMfaChallenge()
  if (!token) {
    return { success: false, code: 'MFA_CHALLENGE_INVALID', error: MFA_EXPIRED_MESSAGE }
  }
  try {
    const { data, refreshToken } = await backendFetchWithMeta<LoginBackendResponse>(
      authEndpoints.mfaEnrollConfirm(),
      {
        method: 'POST',
        headers: await signInDeviceHeaders(),
        signal: AbortSignal.timeout(SIGN_IN_TIMEOUT_MS),
        body: JSON.stringify({ mfa_token: token, code: code.replace(/\s/g, '') }),
      }
    )
    await removeServerCookie(MFA_CHALLENGE_COOKIE)
    // Set to expire with its own attributes: browsers ignore a `__Host-`
    // cookie, even an expired one, without Secure and Path=/.
    ;(await cookies()).set(mfaSetupCookieName(), '', {
      httpOnly: true,
      secure: process.env.SECURE_COOKIES !== 'false',
      sameSite: 'strict',
      maxAge: 0,
      path: '/',
    })
    const recoveryCodes = data.recovery_codes ?? []
    const pending: PendingLogin = {
      rt: refreshToken || data.refresh_token || '',
      login: {
        token_type: data.token_type,
        expires_in: data.expires_in,
        user: data.user,
        tenants: data.tenants,
        suspended_tenants: data.suspended_tenants,
      },
    }
    const encoded = Buffer.from(JSON.stringify(pending)).toString('base64url')
    if (encoded.length > 3800) {
      // Too many memberships to park in a cookie: finish now. The codes are
      // still returned; the page may move on before showing them.
      const result = await completeLogin(data, refreshToken)
      return { ...result, recoveryCodes }
    }
    await setServerCookie(MFA_PENDING_LOGIN_COOKIE, encoded, {
      httpOnly: true,
      secure: process.env.SECURE_COOKIES !== 'false',
      sameSite: 'strict',
      maxAge: 10 * 60,
      path: '/',
    })
    return {
      success: true,
      recoveryCodes,
      user: {
        id: data.user.id,
        email: data.user.email,
        name: data.user.name,
        roles: [],
        emailVerified: true,
        authProvider: 'local',
      },
    }
  } catch (error) {
    return {
      success: false,
      error: error instanceof Error ? error.message : 'Verification failed',
      code: signInRefusal(error),
      retryAfter: errorRetryAfter(error),
    }
  }
}

/**
 * Forced enrollment, last step: the user saved the backup codes; install
 * the parked session and pick the tenant like any other login.
 */
export async function finishMfaEnrollmentAction(): Promise<LoginResult> {
  const cookieStore = await cookies()
  const raw = cookieStore.get(MFA_PENDING_LOGIN_COOKIE)?.value
  await removeServerCookie(MFA_PENDING_LOGIN_COOKIE)
  if (!raw) {
    return { success: false, code: 'MFA_CHALLENGE_INVALID', error: MFA_EXPIRED_MESSAGE }
  }
  try {
    const pending = JSON.parse(Buffer.from(raw, 'base64url').toString('utf8')) as PendingLogin
    return await completeLogin(pending.login, pending.rt)
  } catch (error) {
    return {
      success: false,
      error: error instanceof Error ? error.message : 'Sign-in failed',
      code: signInRefusal(error),
    }
  }
}

const MFA_PENDING_LOGIN_COOKIE = 'mfa_pending_login'

interface PendingLogin {
  rt: string
  login: LoginBackendResponse
}

/** Abandon a pending second step (the user went back to the password form). */
export async function cancelMfaAction(): Promise<void> {
  await removeServerCookie(MFA_CHALLENGE_COOKIE)
}

/**
 * Complete login by selecting a tenant
 * Called after loginAction returns requiresTenantSelection: true
 */
export async function selectTenantAction(tenantId: string): Promise<LoginResult> {
  try {
    const cookieStore = await cookies()
    const refreshToken = cookieStore.get(env.auth.refreshCookieName)?.value

    if (!refreshToken) {
      return {
        success: false,
        code: 'SESSION_EXPIRED',
        error: 'Session expired. Please login again.',
      }
    }

    // Get pending tenants to find the selected one
    const pendingTenantsStr = cookieStore.get(env.cookies.pendingTenants)?.value
    let selectedTenant: LoginTenant | undefined

    if (pendingTenantsStr) {
      try {
        const pendingTenants: LoginTenant[] = JSON.parse(pendingTenantsStr)
        selectedTenant = pendingTenants.find((t) => t.id === tenantId)
      } catch {
        devLog.error('[SelectTenant] Failed to parse pending tenants')
      }
    }

    devLog.log('[SelectTenant] Exchanging token for tenant:', tenantId)

    const { data: tokenData, refreshToken: rotatedRefresh } =
      await backendFetchWithMeta<TokenExchangeResponse>(authEndpoints.token(), {
        method: 'POST',
        body: JSON.stringify({
          refresh_token: refreshToken,
          tenant_id: tenantId,
        }),
      })
    devLog.log('[SelectTenant] Token exchange successful')
    devLog.log('[SelectTenant] access_token length:', tokenData.access_token?.length)
    devLog.log('[SelectTenant] expires_in:', tokenData.expires_in)

    // Store access token in httpOnly cookie
    await setServerCookie(env.auth.cookieName, tokenData.access_token, {
      httpOnly: true,
      secure: process.env.SECURE_COOKIES !== 'false',
      sameSite: 'lax',
      maxAge: tokenData.expires_in || 900,
      path: '/',
    })

    // Update refresh token if rotated (S-3: via Set-Cookie; body is fallback).
    const newRefresh = rotatedRefresh || tokenData.refresh_token
    if (newRefresh) {
      await setServerCookie(env.auth.refreshCookieName, newRefresh, {
        httpOnly: true,
        secure: process.env.SECURE_COOKIES !== 'false',
        sameSite: 'lax',
        maxAge: 7 * 24 * 60 * 60,
        path: '/',
      })
    }

    // Store current tenant info
    await setServerCookie(
      env.cookies.tenant,
      JSON.stringify({
        id: tokenData.tenant_id,
        slug: tokenData.tenant_slug,
        name: selectedTenant?.name || tokenData.tenant_slug,
        role: tokenData.role,
      }),
      {
        httpOnly: false,
        secure: process.env.SECURE_COOKIES !== 'false',
        sameSite: 'lax',
        maxAge: 7 * 24 * 60 * 60,
        path: '/',
      }
    )
    // NOTE: Permissions fetched via /api/v1/me/permissions API (not stored in cookie)

    // Clear pending tenants cookie
    await removeServerCookie(env.cookies.pendingTenants)
    await clearAccountOnlyMarker()

    return {
      success: true,
      message: 'Team selected successfully',
    }
  } catch (error) {
    devLog.error('[SelectTenant] Error:', error)
    const { status, retryAfter } = error as { status?: unknown; retryAfter?: unknown }
    return {
      success: false,
      error: error instanceof Error ? error.message : 'Failed to select team',
      code: errorCode(error),
      ...(typeof status === 'number' ? { status } : {}),
      ...(typeof retryAfter === 'string' ? { retryAfter } : {}),
    }
  }
}

// ============================================
// TOKEN REFRESH
// ============================================

// ============================================
// LOGOUT
// ============================================

/**
 * Clears a session that is over already (expired, revoked) and opens the
 * sign-in page. A person who presses "Sign out" goes through
 * src/lib/sign-out.ts, which says so when the session was not ended.
 */
export async function localLogoutAction(redirectTo?: string): Promise<never> {
  try {
    // The session is over already: one attempt is enough.
    await endApiSession(1)
    await clearSessionCookies()

    // A Server Action's argument comes from the client: only a same-origin
    // path is followed after sign-out, anything else goes to /login.
    const target = validateRedirectUrl(redirectTo, '/login')
    devLog.log('[Logout] All cookies cleared, redirecting to:', target)

    redirect(target)
  } catch (error) {
    // Handle redirect error (expected)
    if (error instanceof Error && error.message === 'NEXT_REDIRECT') {
      throw error
    }
    devLog.error('[Logout] Error:', error)
    redirect('/login')
  }
}

/**
 * Ends the live session of this browser on the API and clears its cookies,
 * without leaving the page. False when the API did not confirm the end: the
 * session may still be alive there, so a caller must not call it ended.
 */
export async function endCurrentSessionAction(): Promise<boolean> {
  const confirmed = await endApiSession()
  await clearSessionCookies()
  return confirmed
}

// ============================================
// GET CURRENT USER
// ============================================

// ============================================
// EMAIL VERIFICATION
// ============================================

/**
 * Verify email with token
 */
export async function verifyEmailAction(
  token: string
): Promise<AuthSuccessResponse<null> | AuthErrorResponse> {
  try {
    await backendFetch<{ message: string }>(authEndpoints.verifyEmail(), {
      method: 'POST',
      body: JSON.stringify({ token }),
    })

    return {
      success: true,
      data: null,
      message: 'Email verified successfully',
    }
  } catch (error) {
    console.error('Email verification error:', error)
    return {
      success: false,
      error: error instanceof Error ? error.message : 'Email verification failed',
    }
  }
}

// ============================================
// CREATE FIRST TEAM
// ============================================

// Response from create-first-team endpoint
interface CreateFirstTeamResponse {
  access_token: string
  refresh_token: string
  token_type: string
  expires_in: number
  tenant_id: string
  tenant_slug: string
  tenant_name: string
  role: string
  /** The organization exists but its owner must set up two-factor first. */
  mfa_required?: boolean
}

export interface CreateFirstTeamInput {
  teamName: string
  teamSlug: string
  /** The starting set (a module preset id); the server applies it at creation. */
  modulePresetId?: string
}

export interface CreateFirstTeamResult {
  success: boolean
  error?: string
  /** The team exists but its owner must set up two-factor authentication first. */
  mfaEnrollmentRequired?: boolean
  tenant?: {
    id: string
    slug: string
    name: string
    role: string
  }
}

/**
 * Create the first team for a new user who has no tenants.
 * This uses the refresh token stored in httpOnly cookie.
 *
 * Flow:
 * 1. Call /api/v1/auth/create-first-team with team name and slug
 * 2. Backend validates refresh token from cookie
 * 3. Backend creates tenant + membership
 * 4. Backend returns access token + refresh token + tenant info
 * 5. Frontend stores tokens and tenant cookie
 */
export async function createFirstTeamAction(
  input: CreateFirstTeamInput
): Promise<CreateFirstTeamResult> {
  try {
    const cookieStore = await cookies()
    const refreshToken = cookieStore.get(env.auth.refreshCookieName)?.value

    if (!refreshToken) {
      return {
        success: false,
        error: 'Session expired. Please login again.',
      }
    }

    devLog.log('[CreateFirstTeam] Creating team:', input.teamName, input.teamSlug)

    // Call backend API with cookies (refresh token in httpOnly cookie)
    const response = await fetch(`${env.api.url}${authEndpoints.createFirstTeam()}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      // Server-to-server: the refresh token goes in the body. A refresh_token
      // cookie is treated as an ambient browser credential by the API and
      // needs the CSRF pair.
      body: JSON.stringify({
        team_name: input.teamName,
        team_slug: input.teamSlug,
        ...(input.modulePresetId ? { module_preset_id: input.modulePresetId } : {}),
        refresh_token: refreshToken,
      }),
    })

    if (!response.ok) {
      const errorData = await response.json().catch(() => ({ message: response.statusText }))
      throw new Error(errorData.message || errorData.error || `HTTP ${response.status}`)
    }

    const data: CreateFirstTeamResponse = await response.json()
    devLog.log('[CreateFirstTeam] Team created successfully:', data.tenant_name)

    // Store access token in httpOnly cookie. An owner who still needs two-factor
    // authentication gets none yet: the session (rotated refresh token below)
    // stays, and the second factor is set up in place before the organization
    // opens.
    if (!data.mfa_required) {
      await setServerCookie(env.auth.cookieName, data.access_token, {
        httpOnly: true,
        secure: process.env.SECURE_COOKIES !== 'false',
        sameSite: 'lax',
        maxAge: data.expires_in || 900,
        path: '/',
      })
    }

    // Store new refresh token
    await setServerCookie(env.auth.refreshCookieName, data.refresh_token, {
      httpOnly: true,
      secure: process.env.SECURE_COOKIES !== 'false',
      sameSite: 'lax',
      maxAge: 7 * 24 * 60 * 60,
      path: '/',
    })

    // Store tenant info cookie
    await setServerCookie(
      env.cookies.tenant,
      JSON.stringify({
        id: data.tenant_id,
        slug: data.tenant_slug,
        name: data.tenant_name,
        role: data.role,
      }),
      {
        httpOnly: false, // Frontend needs to read this
        secure: process.env.SECURE_COOKIES !== 'false',
        sameSite: 'lax',
        maxAge: 7 * 24 * 60 * 60,
        path: '/',
      }
    )
    // NOTE: Permissions fetched via /api/v1/me/permissions API (not stored in cookie)

    // Clear user info cookie (no longer needed after team created)
    await removeServerCookie(env.cookies.userInfo)
    await clearAccountOnlyMarker()

    devLog.log('[CreateFirstTeam] All cookies set, team creation complete')

    return {
      success: !data.mfa_required,
      mfaEnrollmentRequired: data.mfa_required === true,
      tenant: {
        id: data.tenant_id,
        slug: data.tenant_slug,
        name: data.tenant_name,
        role: data.role,
      },
    }
  } catch (error) {
    devLog.error('[CreateFirstTeam] Error:', error)
    return {
      success: false,
      error: error instanceof Error ? error.message : 'Failed to create team',
    }
  }
}

// ============================================
// PASSWORD RESET
// ============================================

/**
 * Request password reset email
 */
export async function forgotPasswordAction(
  email: string
): Promise<AuthSuccessResponse<null> | AuthErrorResponse> {
  try {
    await backendFetch<{ message: string }>(authEndpoints.forgotPassword(), {
      method: 'POST',
      body: JSON.stringify({ email }),
    })

    return {
      success: true,
      data: null,
      message: 'If an account exists with this email, a password reset link has been sent.',
    }
  } catch (error) {
    // Don't expose whether email exists or not
    console.error('Forgot password error:', error)
    return {
      success: true, // Always return success to prevent email enumeration
      data: null,
      message: 'If an account exists with this email, a password reset link has been sent.',
    }
  }
}

/**
 * Request access to the platform (sign-up closed, requests allowed). The API
 * answers every accepted submission the same way, whatever happens to it.
 */
export async function submitAccessRequestAction(input: {
  company: string
  email: string
  note: string
  captchaToken?: string
}): Promise<AuthSuccessResponse<null> | AuthErrorResponse> {
  try {
    const { captchaToken, ...rest } = input
    const data = await backendFetch<{ message: string }>(authEndpoints.accessRequests(), {
      method: 'POST',
      body: JSON.stringify({ ...rest, ...(captchaToken ? { captcha_token: captchaToken } : {}) }),
    })
    return { success: true, data: null, message: data.message }
  } catch (error) {
    return {
      success: false,
      error: error instanceof Error ? error.message : 'Could not send the request',
      code: (error as { code?: unknown } | null)?.code as string | undefined,
    }
  }
}

/** Confirm an access request with the token from the emailed link. */
export async function confirmAccessRequestAction(
  token: string
): Promise<AuthSuccessResponse<null> | AuthErrorResponse> {
  try {
    const data = await backendFetch<{ message: string }>(authEndpoints.accessRequestConfirm(), {
      method: 'POST',
      body: JSON.stringify({ token }),
    })
    return { success: true, data: null, message: data.message }
  } catch (error) {
    return {
      success: false,
      error: error instanceof Error ? error.message : 'This link is invalid or has expired.',
    }
  }
}

/**
 * Reset password with token
 */
export async function resetPasswordAction(
  token: string,
  newPassword: string,
  revokeApiKeys = false,
  /** The address the link named: the API refuses the pair when it is not the token's account. */
  email?: string
): Promise<AuthSuccessResponse<null> | AuthErrorResponse> {
  try {
    await backendFetch<{ message: string }>(authEndpoints.resetPassword(), {
      method: 'POST',
      headers: await signInDeviceHeaders(),
      body: JSON.stringify({
        token,
        new_password: newPassword,
        revoke_api_keys: revokeApiKeys,
        ...(email ? { email } : {}),
      }),
    })

    return {
      success: true,
      data: null,
      message: 'Password reset successful. You can now login with your new password.',
    }
  } catch (error) {
    console.error('Reset password error:', error)
    return {
      success: false,
      error: error instanceof Error ? error.message : 'Password reset failed',
      code: errorCode(error),
    }
  }
}

// ============================================
// CHANGE PASSWORD
// ============================================

/**
 * Email-first sign-in: asks whether the email's domain signs in through an
 * organization's SSO. Any failure answers "password".
 */
export async function discoverSignInAction(
  email: string
): Promise<{ next: 'sso' | 'password'; org: string }> {
  try {
    const data = await backendFetch<{ next?: string; org?: string }>(authEndpoints.discover(), {
      method: 'POST',
      body: JSON.stringify({ email }),
    })
    if (data.next === 'sso' && typeof data.org === 'string' && data.org) {
      return { next: 'sso', org: data.org }
    }
  } catch {
    // Discovery is a convenience: sign-in still works without it.
  }
  return { next: 'password', org: '' }
}

// ============================================
// ONBOARDING (api RFC-104)
// ============================================

export interface OnboardingInvitation {
  ref: string
  organization_name: string
  role: string
  invited_by?: string
  expires_at: string
}

export interface OnboardingOrganization {
  ref: string
  organization_name: string
  domain: string
  /** join: joins at once; request: asks the organization's administrators. */
  mode: 'join' | 'request'
  pending: boolean
}

export interface OnboardingOptions {
  email_verified: boolean
  invitations: OnboardingInvitation[]
  organizations: OnboardingOrganization[]
  can_create_organization: boolean
  pending_requests: number
}

export type OnboardingOptionsResult =
  | { success: true; options: OnboardingOptions }
  | { success: false; error: string; code?: string; sessionExpired?: boolean }

/** The onboarding offers of the signed-in account without an organization. */
export async function onboardingOptionsAction(): Promise<OnboardingOptionsResult> {
  const refreshToken = (await cookies()).get(env.auth.refreshCookieName)?.value
  if (!refreshToken) return { success: false, error: 'session', sessionExpired: true }
  try {
    const options = await backendFetch<OnboardingOptions>(authEndpoints.onboardingOptions(), {
      method: 'POST',
      // Server-to-server: the refresh token goes in the body.
      body: JSON.stringify({ refresh_token: refreshToken }),
    })
    return { success: true, options }
  } catch (error) {
    const code = (error as Error & { code?: string }).code
    return { success: false, code, error: error instanceof Error ? error.message : 'error' }
  }
}

export type OnboardingAcceptResult =
  | { success: true; status: 'joined' | 'requested'; organizationName: string }
  | { success: false; code?: string; error: string; organizationId?: string }

/**
 * Takes one offer. When the account joined, the organization is selected at
 * once (token exchange), so the caller can go straight to the dashboard.
 */
export async function onboardingAcceptAction(ref: string): Promise<OnboardingAcceptResult> {
  const refreshToken = (await cookies()).get(env.auth.refreshCookieName)?.value
  if (!refreshToken) return { success: false, code: 'SESSION', error: 'session' }
  try {
    const res = await backendFetch<{
      status: 'joined' | 'requested'
      organization_name: string
      organization_id?: string
    }>(authEndpoints.onboardingAccept(), {
      method: 'POST',
      body: JSON.stringify({ refresh_token: refreshToken, ref }),
    })
    if (res.status === 'joined' && res.organization_id) {
      const selected = await selectTenantAction(res.organization_id)
      if (!selected.success) {
        // Joined, but the organization does not admit this session yet: it
        // requires two-factor authentication. The caller sends the person to
        // set it up (the session stays), then into the organization.
        if (selected.code === 'MFA_ENROLLMENT_REQUIRED') {
          return {
            success: false,
            code: 'MFA_ENROLLMENT_REQUIRED',
            error: selected.error ?? 'error',
            organizationId: res.organization_id,
          }
        }
        return { success: false, code: 'SELECT_FAILED', error: selected.error ?? 'error' }
      }
    }
    return { success: true, status: res.status, organizationName: res.organization_name }
  } catch (error) {
    const code = (error as Error & { code?: string }).code
    return { success: false, code, error: error instanceof Error ? error.message : 'error' }
  }
}

/**
 * An owner cancels the scheduled deletion of an organization (it is closed
 * to tenant tokens while it waits, so this uses the session's refresh token,
 * like create-first-team). On success the organization is active again.
 */
export async function cancelOrganizationDeletionAction(
  tenantId: string
): Promise<{ success: boolean; code?: string; error?: string }> {
  try {
    const cookieStore = await cookies()
    const refreshToken = cookieStore.get(env.auth.refreshCookieName)?.value
    if (!refreshToken) {
      return {
        success: false,
        code: 'REAUTH_REQUIRED',
        error: 'Session expired. Please login again.',
      }
    }
    const response = await fetch(`${env.api.url}${authEndpoints.cancelOrganizationDeletion()}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      // Server-to-server: the refresh token goes in the body (a cookie would
      // need the CSRF pair).
      body: JSON.stringify({ tenant_id: tenantId, refresh_token: refreshToken }),
    })
    if (!response.ok) {
      const errorData = await response.json().catch(() => ({ message: response.statusText }))
      return {
        success: false,
        code: errorData.code,
        error: errorData.message || `HTTP ${response.status}`,
      }
    }
    return { success: true }
  } catch (error) {
    return { success: false, error: error instanceof Error ? error.message : 'Request failed' }
  }
}
