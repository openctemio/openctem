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
import { authEndpoints } from '@/lib/api/endpoints'
import { browserContextHeaders } from '@/lib/api/browser-context-headers'
import { bindingCookieName, bindingCookieOptions } from '@/features/auth/lib/browser-binding'
import { SSO_LINK_INTENT_COOKIE, SSO_REAUTH_COOKIE } from '@/features/auth/lib/oauth-cookies'
import { setServerCookie } from '@/lib/cookies-server'
import { validateRedirectUrl } from '@/lib/redirect'
import { isAllowedValue, sanitizeLogValue } from '@/lib/log-sanitize'

import type { AuthSuccessResponse, AuthErrorResponse } from '@/features/auth/schemas/auth.schema'
import type { SSOAuthorizeResponse, SSOCallbackResponse, SSOProviderType } from '../types/sso.types'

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

// ============================================
// GET SSO AUTHORIZATION URL
// ============================================

/**
 * Get SSO authorization URL for a tenant's identity provider
 */
export async function getSSOAuthorizeUrl(
  provider: SSOProviderType,
  orgSlug: string,
  redirectTo?: string,
  reauth = false
): Promise<AuthSuccessResponse<{ authorizationUrl: string; state: string }> | AuthErrorResponse> {
  if (!isAllowedValue(SSO_PROVIDER_TYPES, provider)) return UNSUPPORTED_PROVIDER

  try {
    const frontendCallbackUrl = `${env.app.url}/auth/sso/callback/${provider}`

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

    const data = await backendFetch<SSOAuthorizeResponse>(
      `/api/v1/auth/sso/${provider}/authorize?${params.toString()}`,
      { method: 'GET' }
    )

    // Store state in cookie for CSRF verification
    const cookieStore = await cookies()
    cookieStore.set('sso_state', data.state, {
      httpOnly: true,
      secure: process.env.SECURE_COOKIES !== 'false',
      sameSite: 'lax',
      maxAge: 600, // 10 minutes
      path: '/',
    })

    // Browser binding: the API refuses the callback without this secret.
    cookieStore.set(bindingCookieName('sso'), data.browser_binding, bindingCookieOptions())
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
    cookieStore.delete('sso_redirect')
    const reauth = cookieStore.get(SSO_REAUTH_COOKIE)?.value === '1'
    cookieStore.delete(SSO_REAUTH_COOKIE)
    const formerRefresh = reauth ? cookieStore.get(env.auth.refreshCookieName)?.value : undefined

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
    const frontendCallbackUrl = `${env.app.url}/auth/sso/callback/${provider}`

    const data = await backendFetch<SSOCallbackResponse>(`/api/v1/auth/sso/${provider}/callback`, {
      method: 'POST',
      body: JSON.stringify({
        code,
        state,
        redirect_uri: frontendCallbackUrl,
        browser_binding: browserBinding,
      }),
    })

    // Signed in again: the new session replaces the one that asked for it.
    if (formerRefresh) {
      await backendFetch(authEndpoints.logout(), {
        method: 'POST',
        body: JSON.stringify({ refresh_token: formerRefresh }),
      }).catch((error) => console.error('End the former session:', error))
    }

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

    // Store tenant info for auto-selection
    if (data.tenant_slug) {
      cookieStore.set(env.cookies.tenant, data.tenant_slug, {
        httpOnly: false,
        secure: process.env.SECURE_COOKIES !== 'false',
        sameSite: 'lax',
        maxAge: 30 * 24 * 60 * 60, // 30 days
        path: '/',
      })
    }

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
 * navigate to (see initiateSocialLogin for why this does not redirect()).
 */
export async function initiateSSOLogin(
  provider: SSOProviderType,
  orgSlug: string,
  redirectTo?: string,
  reauth = false
): Promise<{ ok: true; url: string } | { ok: false }> {
  const result = await getSSOAuthorizeUrl(provider, orgSlug, redirectTo, reauth)
  if (!result.success) return { ok: false }
  return { ok: true, url: result.data.authorizationUrl }
}
