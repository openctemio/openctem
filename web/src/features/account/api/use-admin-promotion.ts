/**
 * A request to make this account a platform administrator
 * (server/docs/architecture/admin-promotion.md). A super admin asked; the
 * account answers on /admin-promotion with the token from the e-mailed link
 * and, to accept, a fresh code from its own authenticator app. The token
 * always travels in the body.
 */

import useSWR from 'swr'
import { get, post } from '@/lib/api/client'
import { userEndpoints } from '@/lib/api/endpoints'
import { accountMutate, mutate } from '@/lib/swr-mutate'
import { useBootstrapPending } from '@/context/bootstrap-provider'

export interface AdminPromotionPending {
  role: 'super_admin' | 'ops_admin' | 'readonly'
  requested_by_email?: string
  expires_at: string
}

export const ADMIN_PROMOTION_ENDPOINT = '/api/v1/me/admin-promotion'

/** The waiting request, or null. `enabled: false` skips the read. */
export function useAdminPromotion(enabled = true) {
  const bootstrapPending = useBootstrapPending()
  const { data, error, isLoading, mutate } = useSWR<{ pending: AdminPromotionPending | null }>(
    enabled && !bootstrapPending ? ADMIN_PROMOTION_ENDPOINT : null,
    (url: string) => get<{ pending: AdminPromotionPending | null }>(url),
    { revalidateOnFocus: false, revalidateIfStale: false }
  )
  return { pending: data?.pending ?? null, error, isLoading, mutate }
}

/** After an answer the profile no longer says a promotion waits (the shell notice). */
function refreshProfile() {
  void mutate(userEndpoints.me())
  void accountMutate(userEndpoints.me())
}

export async function acceptAdminPromotion(token: string, code: string) {
  await post<void>(`${ADMIN_PROMOTION_ENDPOINT}/accept`, { token, code })
  refreshProfile()
}

export async function declineAdminPromotion(token: string) {
  await post<void>(`${ADMIN_PROMOTION_ENDPOINT}/decline`, { token })
  refreshProfile()
}
