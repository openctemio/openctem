/**
 * SSO Auth Server Actions
 *
 * Server-side actions for per-tenant SSO authentication
 * Follows the same pattern as social-auth-actions.ts
 *
 * Flow:
 * 1. Login page detects ?org= parameter
 * 2. Frontend fetches active SSO providers for the org
 * 3. User clicks SSO button → getSSOAuthorizeUrl()
 * 4. User authenticates with the identity provider
 * 5. Provider redirects back → handleSSOCallback()
 * 6. Backend creates/finds user, generates JWT
 * 7. Frontend stores tokens in cookies and redirects
 */

'use server'

import { cookies } from 'next/headers'

import { env } from '@/lib/env'
import { browserContextHeaders } from '@/lib/api/browser-context-headers'
import { bindingCookieName, bindingCookieOptions } from '@/features/auth/lib/browser-binding'
import { endApiSession } from '@/features/auth/lib/end-session'
import {
  LEFT_COOKIE_MAX_AGE,
  SSO_LINK_INTENT_COOKIE,
  SSO_REAUTH_COOKIE,
  leavingCookieName,
  leftCookieName,
} from '@/features/auth/lib/oauth-cookies'
import { setServerCookie } from '@/lib/cookies-server'
import { ssoCallbackUrl } from '@/features/sso/lib/callback-url'
import { validateRedirectUrl } from '@/lib/redirect'
import { isAllowedValue, sanitizeLogValue } from '@/lib/log-sanitize'

import type { AuthSuccessResponse, AuthErrorResponse } from '@/features/auth/schemas/auth.schema'
import type {
  SSOAuthorizeResponse,
  SSOCallbackResponse,
  SSOLeavingPage,
  SSOProviderType,
} from '../types/sso.types'

// ============================================
// HELPERS
// ============================================

// Server Action arguments come straight from the client: the provider is
// checked against this list before it is put into a backend URL path.
const SSO_PROVIDER_TYPES: readonly SSOProviderType[] = ['entra_id', 'okta', 'google_workspace']
const UNSUPPORTED_PROVIDER: AuthErrorResponse = {
  success: false,
  error: 'Unsupported identity provider',
}

async function backendFetch<T>(endpoint: string, options: RequestInit = {}): Promise<T> {
  const url = `${env.api.url}${endpoint}`

  const response = await fetch(url, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      ...(await browserContextHeaders()),
      ...options.headers,
    },
  })

  if (!response.ok) {
    const errorData = await response.json().catch(() => ({ message: response.statusText }))
    const err = new Error(errorData.message || errorData.error || `HTTP ${response.status}`)
    if (typeof errorData.code === 'string') (err as Error & { code?: string }).code = errorData.code
    throw err
  }

  return response.json()
}

/** The return address a sign-in of this provider sends, to compare with the server's. */
export async function getSSOCallbackUrl(provider: SSOProviderType): Promise<string> {
  return isAllowedValue(SSO_PROVIDER_TYPES, provider) ? ssoCallbackUrl(provider) : ''
}

// ============================================
// GET SSO AUTHORIZATION URL
// ============================================

/**
 * Get SSO authorization URL for a tenant's identity provider, or the page to
 * show first (`leave`; no sign-in has started then). `confirmed` says the
 * person pressed Continue on it.
 */
export async function getSSOAuthorizeUrl(
  provider: SSOProviderType,
  orgSlug: string,
  redirectTo?: string,
  reauth = false,
  confirmed = false
): Promise<
  | AuthSuccessResponse<{ authorizationUrl: string; state: string; leave?: SSOLeavingPage }>
  | AuthErrorResponse
> {
  if (!isAllowedValue(SSO_PROVIDER_TYPES, provider)) return UNSUPPORTED_PROVIDER

  try {
    const frontendCallbackUrl = ssoCallbackUrl(provider)

    const params = new URLSearchParams({
      org: orgSlug,
      redirect_uri: frontendCallbackUrl,
    })
    if (redirectTo) {
      params.set('final_redirect', redirectTo)
    }
    // Step-up: the identity provider must authenticate the user again
    // (prompt=login / max_age=0); the API checks auth_time on the way back.
    if (reauth) {
      params.set('reauth', 'true')
    }

    if (confirmed) params.set('confirmed', 'true')

    const cookieStore = await cookies()
    const left = cookieStore.get(leftCookieName())?.value
    const data = await backendFetch<SSOAuthorizeResponse>(
      `/api/v1/auth/sso/${provider}/authorize?${params.toString()}`,
      { method: 'GET', ...(left && { headers: { 'X-Sso-Left': left } }) }
    )
    if (data.leave) {
      return { success: true, data: { authorizationUrl: '', state: '', leave: data.leave } }
    }

    // Store state in cookie for CSRF verification
    cookieStore.set('sso_state', data.state, {
      httpOnly: true,
      secure: process.env.SECURE_COOKIES !== 'false',
      sameSite: 'lax',
      maxAge: 600, // 10 minutes
      path: '/',
    })

    // Browser binding: the API refuses the callback without this secret.
    cookieStore.set(bindingCookieName('sso'), data.browser_binding, bindingCookieOptions())
    if (data.leaving) {
      cookieStore.set(leavingCookieName(), data.leaving, bindingCookieOptions())
    } else cookieStore.delete(leavingCookieName())
    // A sign-in, not a link: drop a link intent left by an abandoned link.
    cookieStore.delete(SSO_LINK_INTENT_COOKIE)
    if (reauth) cookieStore.set(SSO_REAUTH_COOKIE, '1', bindingCookieOptions())
    else cookieStore.delete(SSO_REAUTH_COOKIE)

    // Store org slug for callback
    cookieStore.set('sso_org', orgSlug, {
      httpOnly: true,
      secure: process.env.SECURE_COOKIES !== 'false',
      sameSite: 'lax',
      maxAge: 600,
      path: '/',
    })

    // Store redirect destination (validated to prevent open redirect)
    if (redirectTo) {
      cookieStore.set('sso_redirect', validateRedirectUrl(redirectTo, '/'), {
        httpOnly: true,
        secure: process.env.SECURE_COOKIES !== 'false',
        sameSite: 'lax',
        maxAge: 600,
        path: '/',
      })
    }

    return {
      success: true,
      data: {
        authorizationUrl: data.authorization_url,
        state: data.state,
      },
    }
  } catch (error) {
    // provider is passed as a separate arg (not interpolated into the format
    // string) so a tainted value can't act as a console format specifier.
    console.error('SSO authorization error:', sanitizeLogValue(provider), error)
    return {
      success: false,
      error: error instanceof Error ? error.message : 'Failed to get SSO authorization URL',
    }
  }
}

// ============================================
// HANDLE SSO CALLBACK
// ============================================

/**
 * Handle SSO callback after user authenticates with identity provider
 */
export async function handleSSOCallback(
  provider: SSOProviderType,
  code: string,
  state: string
): Promise<AuthSuccessResponse<SSOCallbackResponse> | AuthErrorResponse> {
  if (!isAllowedValue(SSO_PROVIDER_TYPES, provider)) return UNSUPPORTED_PROVIDER

  try {
    const cookieStore = await cookies()

    // Every cookie of this attempt is single use: read what the checks need,
    // then clear all of them before any check can return, so no exit path
    // (state mismatch, missing binding, backend refusal) leaves one behind.
    const storedState = cookieStore.get('sso_state')?.value
    const bindingName = bindingCookieName('sso')
    const browserBinding = cookieStore.get(bindingName)?.value
    cookieStore.delete('sso_state')
    cookieStore.delete(bindingName)
    const leaving = cookieStore.get(leavingCookieName())?.value
    cookieStore.delete(leavingCookieName())
    cookieStore.delete('sso_redirect')
    const reauth = cookieStore.get(SSO_REAUTH_COOKIE)?.value === '1'
    cookieStore.delete(SSO_REAUTH_COOKIE)

    // Verify state to prevent CSRF attacks
    if (!storedState || storedState !== state) {
      return {
        success: false,
        error: 'Invalid SSO state. Please try again.',
      }
    }

    // The binding is single use; a missing one is refused by the API too.
    if (!browserBinding) {
      return {
        success: false,
        error: 'Invalid SSO state. Please try again.',
      }
    }

    // Exchange code for tokens via backend
    const frontendCallbackUrl = ssoCallbackUrl(provider)

    const data = await backendFetch<SSOCallbackResponse>(`/api/v1/auth/sso/${provider}/callback`, {
      method: 'POST',
      body: JSON.stringify({
        code,
        state,
        redirect_uri: frontendCallbackUrl,
        browser_binding: browserBinding,
        ...(leaving && { leaving }),
      }),
    })

    // Signed in again: the new session replaces the one that asked for it.
    // Its cookies are still in place here; the new ones overwrite them below.
    if (reauth) await endApiSession()

    // Store tokens in HttpOnly cookies
    await setServerCookie(env.auth.cookieName, data.access_token, {
      httpOnly: true,
      secure: process.env.SECURE_COOKIES !== 'false',
      sameSite: 'lax',
      maxAge: data.expires_in || 900,
      path: '/',
    })

    if (data.refresh_token) {
      await setServerCookie(env.auth.refreshCookieName, data.refresh_token, {
        httpOnly: true,
        secure: process.env.SECURE_COOKIES !== 'false',
        sameSite: 'lax',
        maxAge: 7 * 24 * 60 * 60, // 7 days
        path: '/',
      })
    }

    // Signed in through an address the page was shown for: skip it next time.
    if (data.left) {
      cookieStore.set(leftCookieName(), data.left, {
        ...bindingCookieOptions(),
        maxAge: LEFT_COOKIE_MAX_AGE,
      })
    }

    // No organization cookie: this token has none. /auth/continue opens the
    // organization and sets the cookie together with its token.

    return {
      success: true,
      data,
      message: `Successfully signed in with SSO`,
    }
  } catch (error) {
    console.error('SSO callback error:', sanitizeLogValue(provider), error)
    return {
      success: false,
      error: error instanceof Error ? error.message : 'SSO authentication failed',
      code: (error as { code?: unknown } | null)?.code as string | undefined,
    }
  }
}

// ============================================
// INITIATE SSO LOGIN
// ============================================

/**
 * Start an SSO sign-in and return the identity provider URL for the client to
 * navigate to (see initiateSocialLogin for why this does not redirect()), or
 * the page to show before it.
 */
export async function initiateSSOLogin(
  provider: SSOProviderType,
  orgSlug: string,
  redirectTo?: string,
  reauth = false,
  confirmed = false
): Promise<{ ok: true; url: string } | { ok: true; leave: SSOLeavingPage } | { ok: false }> {
  const result = await getSSOAuthorizeUrl(provider, orgSlug, redirectTo, reauth, confirmed)
  if (!result.success) return { ok: false }
  if (result.data.leave) return { ok: true, leave: result.data.leave }
  return { ok: true, url: result.data.authorizationUrl }
}
