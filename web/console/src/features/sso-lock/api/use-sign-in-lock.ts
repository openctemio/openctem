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
}

const turnOffPath = (tenantId: string, connectionId: string) =>
  `/tenants/${encodeURIComponent(tenantId)}/sso/connections/${encodeURIComponent(connectionId)}/turn-off`

/** What turning the connection off would do now; `stopRequiring` counts passwords as a way in. */
export function useTurnOffPreview(tenantId: string, connectionId: string, stopRequiring: boolean) {
  return useSWR<TurnOffResult>(
    `${turnOffPath(tenantId, connectionId)}${stopRequiring ? '?stop_requiring=true' : ''}`,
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

export function unlockSignIn(tenantId: string, reason: string, totpCode?: string) {
  return adminFetch<SignInLock>(`/tenants/${encodeURIComponent(tenantId)}/sso/unlock`, {
    method: 'POST',
    body: { reason, totp_code: totpCode },
  })
}
