'use client'

import useSWR from 'swr'
import { adminFetch, adminFetcher } from '@console/lib/admin-api/client'
import type { AdminIdentity, AdminRole, AdminUserRecord, Paged } from '../types'

/** The administrator roster (super_admin only; pass enabled=false otherwise). */
export function useAdminUsers(page = 1, enabled = true) {
  return useSWR<Paged<AdminUserRecord>>(
    enabled ? `/users?page=${page}&per_page=50` : null,
    adminFetcher
  )
}

/**
 * Make someone a platform administrator. The account with this email is
 * linked (it must not belong to any organization), or a new sign-in account is
 * created and an invitation e-mailed; the link is returned once only when the platform cannot send e-mail.
 */
export function provisionAdministrator(input: {
  email: string
  name: string
  role: AdminRole
  /** Local emergency-access account (super admins only). */
  break_glass?: boolean
  /** An additional platform role, given in the same request (needs a reason). */
  platform_role?: string
  reason?: string
}) {
  return adminFetch<{
    admin: AdminIdentity
    invitation_emailed: boolean
    invitation_failed?: boolean
    invitation_url?: string
    expires_at?: string
  }>('/administrators', {
    method: 'POST',
    body: input,
  })
}

/**
 * The administrator's reason and fresh authenticator code for a roster
 * change. The code rides in the step-up header (the route confirms it once);
 * the reason goes in the body.
 */
export interface AdminRosterProof {
  reason: string
  totp_code?: string
}

export function updateAdminUser(
  id: string,
  input: { role?: AdminRole; is_active?: boolean; is_break_glass?: boolean },
  proof: AdminRosterProof
) {
  return adminFetch<AdminUserRecord>(`/users/${id}`, {
    method: 'PATCH',
    body: { ...input, reason: proof.reason },
    stepUpCode: proof.totp_code || undefined,
  })
}

/** Remove another admin's two-step verification and end their console sessions. */
export function resetAdminCredentials(id: string, proof: AdminRosterProof) {
  return adminFetch<void>(`/users/${id}/reset-credentials`, {
    method: 'POST',
    body: { reason: proof.reason },
    stepUpCode: proof.totp_code || undefined,
  })
}

/**
 * Records a break-glass account's last sign-in as its periodic test. Another
 * super admin confirms it; an account cannot vouch for its own use.
 */
export function confirmBreakGlassTest(id: string, proof: AdminRosterProof) {
  return adminFetch<AdminUserRecord>(`/users/${id}/break-glass-test`, {
    method: 'POST',
    body: { reason: proof.reason },
    stepUpCode: proof.totp_code || undefined,
  })
}

/** Removes an administrator's identity-provider binding (rebound on next IdP sign-in). */
export function unbindAdminIdP(id: string, proof: AdminRosterProof) {
  return adminFetch<void>(`/users/${id}/idp-binding`, {
    method: 'DELETE',
    body: { reason: proof.reason },
    stepUpCode: proof.totp_code || undefined,
  })
}

/** A promotion of an existing account, waiting for the account to accept. */
export interface AdminPromotionRecord {
  id: string
  email: string
  role: AdminRole
  reason: string
  requested_by_email?: string
  created_at: string
  expires_at: string
}

/**
 * Ask the account that already uses this email to become an administrator.
 * They must have two-step sign-in on and accept with their own sign-in and a
 * fresh code; the link goes only to their inbox. A super admin role also
 * needs a second super admin's approval (the API answers 428 and the
 * console's approval dialog opens).
 */
export function requestAdminPromotion(input: { email: string; role: AdminRole; reason: string }) {
  return adminFetch<AdminPromotionRecord>('/administrators/promotions', {
    method: 'POST',
    body: input,
  })
}

/** Promotions waiting for their account (super admins only). */
export function useAdminPromotions(enabled = true) {
  return useSWR<{ data: AdminPromotionRecord[] }>(
    enabled ? '/administrators/promotions' : null,
    adminFetcher
  )
}

/** Withdraw a waiting promotion; its link stops working. */
export function cancelAdminPromotion(id: string, proof: AdminRosterProof) {
  return adminFetch<void>(`/administrators/promotions/${id}`, {
    method: 'DELETE',
    body: { reason: proof.reason },
    stepUpCode: proof.totp_code || undefined,
  })
}
