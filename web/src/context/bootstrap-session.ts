/**
 * The session parts of GET /me/bootstrap, written into the SWR cache under the
 * keys of the endpoints they replace.
 *
 * Every page of the app shell used to ask, on each load, for the caller's
 * profile (/users/me), their organizations (/users/me/tenants), the unread
 * notification count, the review-queue and approvals badges, the organization policy
 * (/auth/providers), the platform announcements and the sidebar pins. The bootstrap now returns all of them in one response
 * (research/81). Seeding the cache keeps every existing consumer (`useProfile`,
 * `useMyTenants`, the bell, the sidebar badge) working unchanged: they read
 * the seeded value, and those hooks do not revalidate a cached value on mount
 * (`revalidateIfStale: false`), so nothing is fetched twice. Mutations still
 * refresh them with `mutate(key)`, and the WebSocket keeps the unread count live.
 *
 * A field the API left out (an older API, a count the caller may not read, a
 * source that failed) is not seeded, and its hook fetches as before.
 */
import { accountMutate, mutate } from '@/lib/swr-mutate'

import { notificationEndpoints, tenantEndpoints, userEndpoints } from '@/lib/api/endpoints'
import type { TenantMembership } from '@/lib/api/user-tenant-types'
import type { UserProfile } from '@/features/account/types/account.types'
import type { NavPinsResponse } from '@/features/nav-pins/api/use-nav-pins'
import type { SupportActiveList } from '@/lib/api/generated'
import { AI_CONFIG_ENDPOINT, transformAIConfig } from '@/features/ai-triage/lib/ai-config'
import { ASSISTANT_STATUS_URL } from '@/features/assistant/lib/status-key'
import type { AssistantStatus } from '@/features/assistant/types'
import type { ApiAIConfigResponse } from '@/features/ai-triage/api/ai-triage-api.types'
import type { SlaPolicy } from '@/features/sla/api/use-sla-policies-api'
import type { OwnershipInvitationList } from '@/features/account/api/use-ownership-invitations'

export interface BootstrapBadges {
  unread_notifications?: number
  easm_review?: number
  pending_approvals?: number
  ready_to_close?: number
}

/** One platform announcement (GET /api/v1/announcements). */
export interface PlatformAnnouncement {
  id: string
  message: string
  severity: 'info' | 'warning' | 'maintenance'
  starts_at: string
  ends_at?: string
}

export interface BootstrapSessionData {
  user?: UserProfile
  tenants?: TenantMembership[]
  tenant_creation_mode?: string
  /** Whether this server can send email, as GET /auth/providers reports it. */
  email_delivery?: boolean
  badges?: BootstrapBadges
  /** The caller's open ownership invitations (GET /me/ownership-invitations). */
  ownership_invitations?: OwnershipInvitationList
  announcements?: PlatformAnnouncement[]
  /** A limit or module deny applies to the organization (owners and admins). */
  limits_apply?: boolean
  /** An administrator still has to decide about personal email (those who may). */
  work_email_notice?: boolean
  /** The caller's sidebar pins with their live counts (GET /me/pins). */
  pins?: NavPinsResponse
  /** The active platform support grants (GET /organization/support-access/active). */
  support_access?: SupportActiveList
  /** The AI setup summary (GET /findings/ai-triage/config). */
  ai_config?: ApiAIConfigResponse
  /** Whether the assistant can be asked (GET /assistant/status). */
  assistant?: AssistantStatus
  /** The windows that govern the organization's assets. */
  sla?: BootstrapSla
  /** The organization's time zone (Settings, General): due dates use it. */
  time_zone?: string
}

/** The SLA part of the bootstrap: tenant windows, and whether any asset has its own policy. */
export interface BootstrapSla {
  policy: SlaPolicy
  asset_overrides: boolean
}

/**
 * SWR key of the bootstrap's SLA windows: read from the cache only. While it
 * holds a value with `asset_overrides` false, every asset's windows are the
 * organization's, so `GET /assets/{id}/sla-policy` is not asked. A change to
 * an SLA policy clears it (`invalidateBootstrapSla`) and the per-asset reads
 * take over until the next page load.
 */
export const SLA_BOOTSTRAP_KEY = 'bootstrap:sla'

/** Drops the bootstrap SLA windows after an SLA policy changed. */
export function invalidateBootstrapSla(): Promise<unknown> {
  return mutate(SLA_BOOTSTRAP_KEY, null, { revalidate: false })
}

/**
 * SWR key of the bootstrap's limits_apply: read from the cache only (no
 * request), so the settings rail decides whether to list Usage and limits
 * without a call on every page.
 */
export const LIMITS_APPLY_KEY = 'bootstrap:limits_apply'

/**
 * SWR key of the bootstrap's work_email_notice: read from the cache only, so
 * the shell's personal email notice costs no request on any page.
 */
export const WORK_EMAIL_NOTICE_KEY = 'bootstrap:work_email_notice'

/**
 * SWR key of the organization's time zone: read from the cache only. The
 * bootstrap writes it; saving the general settings writes the new one.
 */
export const ORG_TIME_ZONE_KEY = 'bootstrap:time_zone'

/** The platform notices the announcement banner reads. */
export const ANNOUNCEMENTS_URL = '/api/v1/announcements'

/**
 * The attack surface decision count the sidebar badge and the Suggestions
 * tab read: `total` of the suggestion cards (one per card, not per row).
 */
export const EASM_SUGGESTIONS_COUNT_URL = '/api/v1/easm/suggestions?view=count'

/**
 * The approvals this person can decide (the Approvals sidebar badge):
 * `to_decide` of their review queue, under their data scope.
 */
export const PENDING_APPROVALS_COUNT_URL = '/api/v1/approvals?queue=review&page=1&per_page=1'

/**
 * The Ready to close queue (pending closure proposals under the caller's data
 * scope): `total` of the proposals list. Mirrors closure-review's key.
 */
export const READY_TO_CLOSE_COUNT_URL = '/api/v1/findings/closure/proposals?page=1&per_page=1'

/**
 * The caller's open ownership invitations (the shell banner). Mirrors
 * OWNERSHIP_INVITATIONS_ENDPOINT in features/account (a value import would
 * be an import cycle with the bootstrap provider).
 */
export const OWNERSHIP_INVITATIONS_URL = '/api/v1/me/ownership-invitations'

/** The caller's sidebar pins in the current organization. */
export const NAV_PINS_URL = '/api/v1/me/pins'

/** Writes the session parts into the SWR cache, without revalidating them. */
export async function seedSessionCache(data: BootstrapSessionData): Promise<void> {
  const writes: Promise<unknown>[] = []
  const seed = (key: string, value: unknown) =>
    writes.push(mutate(key, value, { revalidate: false }))
  // The account's profile and organizations are not one organization's data:
  // TenantProvider and the shell above the organization epoch read them from
  // the default cache, the pages from the epoch cache (src/lib/swr-mutate.ts).
  const seedAccount = (key: string, value: unknown) => {
    seed(key, value)
    writes.push(accountMutate(key, value, { revalidate: false }))
  }

  if (data.user) seedAccount(userEndpoints.me(), data.user)
  if (data.tenants) seedAccount(userEndpoints.myTenants(), data.tenants)
  if (typeof data.badges?.unread_notifications === 'number')
    seed(notificationEndpoints.unreadCount(), { count: data.badges.unread_notifications })
  if (typeof data.badges?.easm_review === 'number')
    seed(EASM_SUGGESTIONS_COUNT_URL, { cards: [], total: data.badges.easm_review, can_add: false })
  if (typeof data.badges?.pending_approvals === 'number')
    seed(PENDING_APPROVALS_COUNT_URL, {
      data: [],
      total: data.badges.pending_approvals,
      page: 1,
      per_page: 1,
      to_decide: data.badges.pending_approvals,
    })
  if (typeof data.badges?.ready_to_close === 'number')
    seed(READY_TO_CLOSE_COUNT_URL, {
      data: [],
      total: data.badges.ready_to_close,
      page: 1,
      per_page: 1,
      total_pages: 0,
    })
  if (Array.isArray(data.announcements)) seed(ANNOUNCEMENTS_URL, { data: data.announcements })
  if (Array.isArray(data.ownership_invitations?.data))
    seed(OWNERSHIP_INVITATIONS_URL, data.ownership_invitations)
  if (Array.isArray(data.pins?.data)) seed(NAV_PINS_URL, data.pins)
  seed(LIMITS_APPLY_KEY, data.limits_apply === true)
  seed(WORK_EMAIL_NOTICE_KEY, data.work_email_notice === true)
  if (data.support_access && Array.isArray(data.support_access.data))
    seed(tenantEndpoints.supportAccessActive(), data.support_access)
  if (data.ai_config) seed(AI_CONFIG_ENDPOINT, transformAIConfig(data.ai_config))
  if (data.assistant) seed(ASSISTANT_STATUS_URL, data.assistant)
  seed(SLA_BOOTSTRAP_KEY, data.sla ?? null)
  seed(ORG_TIME_ZONE_KEY, data.time_zone ?? null)

  await Promise.all(writes)
}
