'use client'

import { useCallback } from 'react'
import useSWR, { useSWRConfig } from 'swr'
import { adminFetch, AdminApiError } from '@console/lib/admin-api/client'
import { forgetUnlockReason, rememberUnlockReason } from '../lib/unlock-reason'
import { fetchAdminSession, SESSION_KEY } from './session-query'
import type {
  AdminIdPCallbackResult,
  AdminIdPInfo,
  AdminIdentity,
  AdminLoginResult,
} from '../types'

/**
 * The signed-in platform admin, or null when there is no valid console
 * session (401). Other errors surface as `error`.
 */
export function useAdminSession() {
  const { data, error, isLoading, mutate } = useSWR<AdminIdentity | null>(
    SESSION_KEY,
    fetchAdminSession,
    { revalidateOnFocus: true, shouldRetryOnError: false }
  )
  return { admin: data ?? null, isLoading, error: error as Error | undefined, mutate }
}

/**
 * Reads the session again, without subscribing to it: after a decision that
 * changes what it carries (approvals_waiting, the number in the menu).
 */
export function useRefreshAdminSession() {
  const { mutate } = useSWRConfig()
  return useCallback(() => void mutate(SESSION_KEY), [mutate])
}

/**
 * The console's own sign-in: the account's email and password open the TOTP
 * step of a console session. No tenant sign-in is involved. 401: wrong email
 * or password, or not an active unlocked administrator (one answer); 403:
 * CAPTCHA_REQUIRED after repeated failures, or the identity provider is required.
 */
export function adminSignIn(email: string, password: string, captchaToken?: string) {
  return adminFetch<AdminLoginResult>('/auth/login', {
    method: 'POST',
    body: { email, password, captcha_token: captchaToken },
  })
}

/**
 * The console's second step. accountCode: a promoted administrator's first
 * setup also needs a code from their main account's authenticator app.
 */
export function adminVerifyMFA(code: string, accountCode?: string) {
  return adminFetch<AdminIdentity>('/auth/mfa', {
    method: 'POST',
    body: accountCode ? { code, account_code: accountCode } : { code },
  })
}

const SIGN_OUT_TIMEOUT_MS = 15_000

/**
 * Signs this browser out of the console. Returns whether the API confirmed the
 * end of the session. Throws when the console did not get the request: the
 * administrator is then still signed in.
 */
export async function adminLogout(): Promise<boolean> {
  forgetUnlockReason()
  const end = async () => {
    const answer = await adminFetch<{ confirmed?: boolean } | undefined>('/auth/logout', {
      method: 'POST',
      signal: AbortSignal.timeout(SIGN_OUT_TIMEOUT_MS),
    })
    return answer?.confirmed !== false
  }
  try {
    return await end()
  } catch (e) {
    if (!(e instanceof AdminApiError) || e.status !== 403) throw e
  }
  // The page's CSRF token is missing or old: validate returns a fresh one.
  try {
    await adminFetch('/auth/validate', { signal: AbortSignal.timeout(SIGN_OUT_TIMEOUT_MS) })
  } catch (e) {
    if (e instanceof AdminApiError && e.status === 401) return true // No session left.
    throw e
  }
  return end()
}

/** Whether the sign-in page offers the administrators' identity provider. */
export function adminIdPInfo() {
  return adminFetch<AdminIdPInfo>('/auth/idp')
}

/**
 * Starts an identity-provider sign-in. The API sets the HttpOnly admin_idp
 * cookie the callback must present; the browser then goes to the returned URL.
 */
export function adminIdPStart() {
  return adminFetch<{ authorization_url: string }>('/auth/idp/start', { method: 'POST' })
}

/** Finishes an identity-provider sign-in with what the IdP redirected back with. */
export function adminIdPCallback(code: string, state: string) {
  return adminFetch<AdminIdPCallbackResult>('/auth/idp/callback', {
    method: 'POST',
    body: { code, state },
  })
}

/** Changes the signed-in administrator's own password; every session ends. */
export function adminChangePassword(currentPassword: string, newPassword: string) {
  return adminFetch<void>('/auth/password', {
    method: 'POST',
    body: { current_password: currentPassword, new_password: newPassword },
  })
}

/** One action the unlock code also confirms, bound to what it acts on. */
export interface ElevateConfirm {
  action: string
  target: string
  /** The dialog's random value; the action is sent with it again. */
  nonce: string
}

/**
 * Elevates the console session to `role` (not above the administrator's own)
 * for `minutes` (15-60), with a reason and a fresh code.
 */
export async function adminElevate(
  role: string,
  minutes: number,
  reason: string,
  code = '',
  confirm?: ElevateConfirm,
  /** What the confirmed action is called, for the security key dialog. */
  confirmLabel = ''
) {
  // The code typed in the elevate dialog rides in the step-up header, so the
  // route confirms it at once and no second dialog opens. Without one (a
  // security key confirms), the route refuses and the step-up dialog asks.
  const res = await adminFetch<{ role: string; elevated_until: string }>('/auth/elevate', {
    method: 'POST',
    body: { role, minutes, reason, ...(confirm ? { confirm } : {}) },
    stepUpCode: code || undefined,
    ...(confirm ? { unlock: { ...confirm, minutes, label: confirmLabel } } : {}),
  })
  // The changes made under this unlock start from its reason.
  rememberUnlockReason(reason, res.elevated_until)
  return res
}

/** Ends the session's elevation: read-only again at once. */
export function adminEndElevation() {
  forgetUnlockReason()
  return adminFetch<void>('/auth/elevate', { method: 'DELETE' })
}
