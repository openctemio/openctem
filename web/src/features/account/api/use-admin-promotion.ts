/**
 * A request to make this account a platform administrator
 * (server/docs/architecture/admin-promotion.md). A super admin asked; the
 * account answers on /admin-promotion with the token from the e-mailed link
 * and, to accept, a fresh code from its own authenticator app. The token
 * always travels in the body.
 */

import useSWR from 'swr'
import { get, post } from '@/lib/api/client'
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

export function acceptAdminPromotion(token: string, code: string) {
  return post<void>(`${ADMIN_PROMOTION_ENDPOINT}/accept`, { token, code })
}

export function declineAdminPromotion(token: string) {
  return post<void>(`${ADMIN_PROMOTION_ENDPOINT}/decline`, { token })
}
