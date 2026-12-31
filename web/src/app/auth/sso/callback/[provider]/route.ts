/**
 * Organization SSO callback (Microsoft Entra ID, Okta, Google Workspace).
 *
 * A Route Handler, not a page: finishing the sign-in writes cookies (the
 * session tokens, and clears the SSO state, browser binding and return path),
 * and Next.js allows cookie writes only in a Route Handler or a Server Action.
 * As a page, the first cookie write threw "Cookies can only be modified in a
 * Server Action or Route Handler" and every organization SSO sign-in landed
 * back on /login.
 */

import { redirect } from 'next/navigation'
import { cookies } from 'next/headers'
import type { NextRequest } from 'next/server'

import { bindingCookieName } from '@/features/auth/lib/browser-binding'
import {
  SSO_LANDING_COOKIE,
  SSO_LANDING_COOKIE_MAX_AGE,
  SSO_LANDING_COOKIE_PATH,
  SSO_LINK_INTENT_COOKIE,
  SSO_REAUTH_COOKIE,
  leavingCookieName,
} from '@/features/auth/lib/oauth-cookies'
import { loginErrorCodeFor } from '@/features/auth/lib/auth-error-codes'
import { continueHref } from '@/features/auth/lib/continue-href'
import { loginErrorHref } from '@/features/auth/lib/login-error'
import { handleSSOCallback } from '@/features/sso/actions/sso-auth-actions'
import { validateRedirectUrl } from '@/lib/redirect'
import type { SSOProviderType } from '@/features/sso/types/sso.types'

export const dynamic = 'force-dynamic'

const validProviders: SSOProviderType[] = ['entra_id', 'okta', 'google_workspace']

function isValidProvider(provider: string): provider is SSOProviderType {
  return validProviders.includes(provider as SSOProviderType)
}

export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ provider: string }> }
) {
  const { provider } = await params
  const search = request.nextUrl.searchParams
  const code = search.get('code')
  const state = search.get('state')

  // A sign-in test started in the admin console (its state starts with
  // "test."; a sign-in's never does): the API checks and records the answer. It is
  // no sign-in, and the cookies of one under way stay as they are.
  if (state?.startsWith('test.') && isValidProvider(provider)) {
    const answer = new URLSearchParams({ state })
    if (code) answer.set('code', code)
    const error = search.get('error')
    if (error) answer.set('error', error)
    redirect(`/api/v1/auth/sso-test/${provider}/callback?${answer.toString()}`)
  }

  // Read the organization and the return path before the callback clears them.
  const cookieStore = await cookies()
  const orgSlug = cookieStore.get('sso_org')?.value || ''
  const redirectTo = validateRedirectUrl(cookieStore.get('sso_redirect')?.value, '/')
  // Signing in again to confirm an action: the person is still signed in, so
  // the sign-in page must open for that alone, with the way back.
  const reauth = cookieStore.get(SSO_REAUTH_COOKIE)?.value === '1'
  const back = {
    ...(orgSlug && { org: orgSlug }),
    ...(reauth && { reauth: '1', ...(redirectTo !== '/' && { redirect: redirectTo }) }),
  }

  // Linking the organization's sign-in to the signed-in account (Account >
  // Security): the link route finishes it, so hand over before anything here
  // consumes the attempt's cookies.
  if (isValidProvider(provider) && cookieStore.get(SSO_LINK_INTENT_COOKIE)?.value === provider) {
    const forward = new URLSearchParams()
    if (code) forward.set('code', code)
    if (state) forward.set('state', state)
    if (search.get('error')) forward.set('error', '1')
    redirect(`/auth/sso/link/${provider}?${forward.toString()}`)
  }

  // These exits come before the callback action, which clears the attempt's
  // single-use cookies itself, so clear them here.
  const clearAttempt = () => {
    cookieStore.delete('sso_state')
    cookieStore.delete('sso_redirect')
    cookieStore.delete(SSO_REAUTH_COOKIE)
    cookieStore.delete(bindingCookieName('sso'))
    cookieStore.delete(leavingCookieName())
  }
  if (!isValidProvider(provider)) {
    clearAttempt()
    redirect(loginErrorHref('invalid_provider', back))
  }
  // error_description is the provider's free text: never echo it on /login.
  if (search.get('error')) {
    clearAttempt()
    redirect(loginErrorHref('provider_error', back))
  }
  if (!code || !state) {
    clearAttempt()
    redirect(loginErrorHref('missing_params', back))
  }

  const result = await handleSSOCallback(provider, code, state)
  if (!result.success) {
    // The API's code picks the message (waiting for approval, not a member,
    // no seat, ...), never its text.
    redirect(loginErrorHref(loginErrorCodeFor(result.code), back))
  }
  cookieStore.delete('sso_org')
  // The new token names no organization yet: /auth/continue opens the one the
  // person signed in to (a new request, so it reads the cookies just set).
  if (result.data.tenant_slug) {
    cookieStore.set(SSO_LANDING_COOKIE, result.data.tenant_slug, {
      httpOnly: true,
      secure: process.env.SECURE_COOKIES !== 'false',
      sameSite: 'lax',
      path: SSO_LANDING_COOKIE_PATH,
      maxAge: SSO_LANDING_COOKIE_MAX_AGE,
    })
  }
  redirect(continueHref(redirectTo))
}
