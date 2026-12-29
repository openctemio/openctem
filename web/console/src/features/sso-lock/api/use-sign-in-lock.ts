/**
 * Turning off a sign-in connection of an organization at once, and the lock that
 * keeps it off (server/docs/specs/organization-sign-in-emergency-off.md).
 */

'use client'

import useSWR from 'swr'
import { adminFetch, adminFetcher } from '@console/lib/admin-api/client'

/** What turning a connection off means for people. Numbers only. */
export interface ConnectionNumbers {
  signed_out: number
  may_lose_access: number
  owners: number
  owners_still_in: number
}

export interface TurnOffResult {
  /** entra_id, okta, google_workspace or saml. */
  provider: string
  name?: string
  /** The organization requires single sign-on. */
  required: boolean
  locked: boolean
  /** Missing when they could not be counted; the connection is off all the same. */
  numbers?: ConnectionNumbers
  stopped_requiring?: boolean
  stop_requiring_failed?: boolean
}

export interface SignInLock {
  locked: boolean
  at?: string
  reason?: string
  by?: string
  /** Connections that are on although they were off when it was locked. */
  turned_on_since?: { provider: string; name?: string }[]
}

const turnOffPath = (tenantId: string, connectionId: string) =>
  `/tenants/${encodeURIComponent(tenantId)}/sso/connections/${encodeURIComponent(connectionId)}/turn-off`

/**
 * What turning the connection off would do now, with the choices of the dialog:
 * `stopRequiring` counts passwords as a way in, `locked` ends more sessions.
 */
export function useTurnOffPreview(
  tenantId: string,
  connectionId: string,
  { stopRequiring, locked }: { stopRequiring: boolean; locked: boolean }
) {
  return useSWR<TurnOffResult>(
    `${turnOffPath(tenantId, connectionId)}?stop_requiring=${stopRequiring}&locked=${locked}`,
    adminFetcher,
    { keepPreviousData: true, revalidateOnFocus: false }
  )
}

export function useSignInLock(tenantId: string) {
  return useSWR<SignInLock>(`/tenants/${encodeURIComponent(tenantId)}/sso/lock`, adminFetcher)
}

export function turnOffConnection(
  tenantId: string,
  connectionId: string,
  input: { reason: string; locked: boolean; stopRequiring: boolean; totpCode?: string }
) {
  return adminFetch<TurnOffResult>(turnOffPath(tenantId, connectionId), {
    method: 'POST',
    body: {
      reason: input.reason,
      locked: input.locked,
      stop_requiring: input.stopRequiring,
      totp_code: input.totpCode,
    },
  })
}

/** Locks an organization that has no connection that is on. */
export function lockSignIn(tenantId: string, input: { reason: string; totpCode?: string }) {
  return adminFetch<{ signed_out: number }>(`/tenants/${encodeURIComponent(tenantId)}/sso/lock`, {
    method: 'POST',
    body: { reason: input.reason, totp_code: input.totpCode },
  })
}

/** `lockedAt` is the `at` of the lock the person read; a later one stays. */
export function unlockSignIn(
  tenantId: string,
  input: { reason: string; lockedAt?: string; totpCode?: string }
) {
  return adminFetch<SignInLock>(`/tenants/${encodeURIComponent(tenantId)}/sso/unlock`, {
    method: 'POST',
    body: { reason: input.reason, locked_at: input.lockedAt, totp_code: input.totpCode },
  })
}
