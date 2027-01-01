'use client'

import useSWR from 'swr'
import { adminFetch, adminFetcher } from '@console/lib/admin-api/client'
import type {
  AdminCreatedOrganizationUser,
  AdminCreateOrganizationUserInput,
  AdminOwnerRecoveryInput,
  AdminOrganization,
  AdminOrganizationList,
  AdminOrganizationUserList,
  AdminOwnerInvitationResult,
  CreatedOrganization,
  CreateOrganizationInput,
} from '../types'

export interface OrganizationQuery {
  search?: string
  /** none: no active owner; present: has one. */
  owner?: '' | 'none' | 'present'
  /** The platform status; '' for every organization. */
  status?: '' | 'active' | 'suspended' | 'pending_deletion'
  /** refused: has a live automation whose owner may not ask the AI. */
  ai?: '' | 'refused'
  page?: number
  perPage?: number
}

function listPath(query: OrganizationQuery): string {
  const { search, owner, status, ai, page = 1, perPage = 25 } = query
  const q = new URLSearchParams({ page: String(page), per_page: String(perPage) })
  if (search?.trim()) q.set('search', search.trim())
  if (owner) q.set('owner', owner)
  if (status) q.set('status', status)
  if (ai) q.set('ai', ai)
  return `/tenants?${q.toString()}`
}

/** Cross-tenant organization list (newest first). */
export function useOrganizations(query: OrganizationQuery) {
  return useSWR<AdminOrganizationList>(listPath(query), adminFetcher, { keepPreviousData: true })
}

export function useOrganization(id: string | null) {
  return useSWR<AdminOrganization>(id ? `/tenants/${id}` : null, adminFetcher)
}

/** Creates the organization (and the owner's account when it does not exist yet). */
export function createOrganization(input: CreateOrganizationInput) {
  return adminFetch<CreatedOrganization>('/tenants', { method: 'POST', body: input })
}

/** Members of one organization, for the console's Users section. */
export function useOrganizationUsers(id: string | null) {
  return useSWR<AdminOrganizationUserList>(id ? `/tenants/${id}/users` : null, adminFetcher)
}

/**
 * Create the first owner of an organization that has none (ops_admin+). The
 * API refuses (409) once the organization has an owner. A plain call, not
 * SWR: the response may carry a one-time setup token that must not be cached.
 */
export function createOrganizationUser(
  id: string,
  input: AdminCreateOrganizationUserInput,
  confirmNonce?: string
) {
  return adminFetch<AdminCreatedOrganizationUser | AdminOwnerInvitationResult>(
    `/tenants/${id}/users`,
    {
      method: 'POST',
      body: input,
      confirmNonce,
    }
  )
}

/** Sends the pending (or expired) ownership invitation again (ops_admin+, step-up). */
export function resendOwnerInvitation(id: string) {
  return adminFetch<AdminOwnerInvitationResult>(
    `/tenants/${encodeURIComponent(id)}/owner-invitation/resend`,
    { method: 'POST' }
  )
}

/**
 * Without email: a new one-time set-password link for the organization's new
 * owner account, returned once (ops_admin+, fresh step-up, reason, audited).
 * The answer is a bearer secret: it goes straight into the one-time dialog.
 */
export function issueOwnerSetupLink(
  userId: string,
  organizationId: string,
  reason: string,
  confirmNonce?: string
) {
  return adminFetch<AdminCreatedOrganizationUser>(
    `/platform-users/${encodeURIComponent(userId)}/setup-link`,
    { method: 'POST', body: { organization_id: organizationId, reason }, confirmNonce }
  )
}

/** Withdraws the pending ownership invitation (ops_admin+, step-up). */
export function cancelOwnerInvitation(id: string) {
  return adminFetch<AdminOwnerInvitationResult>(
    `/tenants/${encodeURIComponent(id)}/owner-invitation`,
    { method: 'DELETE' }
  )
}

/**
 * Owner recovery (super admin, reason + fresh authenticator code). The
 * set-password link is emailed and never returned.
 */
export function recoverOrganizationOwner(id: string, input: AdminOwnerRecoveryInput) {
  // The code goes in the step-up header: the route confirms it once.
  const { totp_code: stepUpCode, ...body } = input
  return adminFetch<AdminCreatedOrganizationUser>(`/tenants/${id}/users`, {
    method: 'POST',
    body: { ...body, recovery: true },
    stepUpCode,
  })
}

/** What Require SSO needs before it can be turned on, and what turning it on revokes. */
export interface SSOEnforcementReadiness {
  /** An owner or admin has signed in through the organization's identity provider. */
  admin_sso_signin: boolean
  /** An owner has two-factor authentication, so owner break-glass works. */
  owner_second_factor: boolean
  /** Live user API keys that exist now. */
  api_keys: number
  /** Live connector (AI client) grants that exist now. */
  connector_grants: number
}

export interface SSOEnforcementState {
  enforced: boolean
  readiness?: SSOEnforcementReadiness
}

export function useSSOEnforcement(id: string | null) {
  return useSWR<SSOEnforcementState>(id ? `/tenants/${id}/sso/enforcement` : null, adminFetcher)
}

/**
 * Turns Require SSO on or off. When turning it on, `revokeCredentials` (default
 * true on the API) revokes the user API keys and connector grants that exist
 * at that moment; keys made later from SSO sessions keep working. `ended` says
 * how many were revoked, or that it failed: send true again to try again.
 */
export function setSSOEnforcement(id: string, enforced: boolean, revokeCredentials?: boolean) {
  return adminFetch<{
    enforced: boolean
    ended?: { connections: number; api_keys: number; failed: boolean }
  }>(`/tenants/${id}/sso/enforcement`, {
    method: 'PUT',
    body:
      revokeCredentials === undefined
        ? { enforced }
        : { enforced, revoke_credentials: revokeCredentials },
  })
}

/**
 * Suspends an organization or lifts the suspension (ops admin and up; the
 * API asks for a fresh authenticator code and keeps the reason in the admin
 * audit log).
 */
export function setOrganizationSuspended(
  id: string,
  suspended: boolean,
  reason: string,
  confirmNonce?: string
) {
  return adminFetch<{ status: string }>(
    `/tenants/${encodeURIComponent(id)}/${suspended ? 'suspend' : 'unsuspend'}`,
    { method: 'POST', body: { reason }, confirmNonce }
  )
}

/**
 * Deletes an organization at once, whatever its status (super admin; a
 * fresh authenticator code and a reason, kept in the admin audit log).
 */
export function purgeOrganization(id: string, reason: string, totpCode?: string) {
  return adminFetch<{ status: string }>(`/tenants/${encodeURIComponent(id)}/purge`, {
    method: 'POST',
    body: { reason, totp_code: totpCode },
  })
}

/**
 * Replaces the wrong email of an owner who has not set a password yet and
 * issues a new set-password link for the new address (ops_admin+, fresh
 * step-up, reason, audited). Emailed when the server can send email, else
 * returned once: the answer is a bearer secret.
 */
export function changePendingOwnerEmail(
  userId: string,
  organizationId: string,
  newEmail: string,
  reason: string
) {
  return adminFetch<AdminCreatedOrganizationUser>(
    `/platform-users/${encodeURIComponent(userId)}/owner-email`,
    { method: 'POST', body: { organization_id: organizationId, new_email: newEmail, reason } }
  )
}
