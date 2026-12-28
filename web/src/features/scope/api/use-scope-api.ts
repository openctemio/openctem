/**
 * Scope Configuration API Hooks
 *
 * SWR hooks for fetching and mutating scope configuration data from backend
 * Following CTEM (Continuous Threat Exposure Management) Scoping phase
 *
 * Tenant is determined from JWT token (token-based tenant)
 */

'use client'

import { useEffect, useState } from 'react'
import useSWR, { type SWRConfiguration } from 'swr'
import useSWRMutation from 'swr/mutation'
import { get, post, put, del } from '@/lib/api/client'
import { handleApiError } from '@/lib/api/error-handler'
import { invalidateScanZonesCache } from '@/lib/api/scan-zone-hooks'
import { useTenant } from '@/context/tenant-provider'
import { Permission, useHasPermission } from '@/lib/permissions'
import type {
  ApiScopeReach,
  BulkScopeTargetItemInput,
  ScopeT2MaxDuration,
  ApiScopeTarget,
  ApiScopeTargetListResponse,
  ApiScopeExclusion,
  ApiScopeExclusionListResponse,
  ApiScopeStats,
  ApiCheckScopeResponse,
  CheckScopeInput,
  ScopeTargetFilters,
  ScopeExclusionFilters,
  CreateScopeTargetInput,
  UpdateScopeTargetInput,
  ApiScopeReplace,
  ReplaceScopeTargetInput,
  CreateScopeExclusionInput,
  UpdateScopeExclusionInput,
  BulkDeleteTargetsInput,
  BulkCreateScopeTargetsInput,
  ApiBulkScopeTargetsResponse,
  BulkDeleteExclusionsInput,
  BulkUpdateTargetsInput,
  BulkOperationResponse,
  ApiScopeSettings,
  UpdateScopeSettingsInput,
  PathExclusionFields,
  SetExclusionTestingInput,
  ApiScopeProviderAddresses,
  ApiScopeProviderMove,
  ApiScopeProviderKeep,
  ApiBulkScopeTargetActionResponse,
  ApiBulkScopeTargetPreview,
  ApiScopeProviderCounts,
  BulkScopeTargetActionInput,
  BulkScopeTargetPreviewAction,
} from './scope-api.types'
import { isScopeEntryChanged } from '../lib/scope-codes'
import { countsUnknown } from '../lib/status-counts'

// ============================================
// SWR CONFIGURATION
// ============================================

const defaultConfig: SWRConfiguration = {
  revalidateOnFocus: false,
  revalidateOnReconnect: true,
  // Don't retry on client errors (4xx) - only retry on server/network errors
  shouldRetryOnError: (error) => {
    // Don't retry on 4xx errors (client errors like 403, 404, etc.)
    if (error?.statusCode >= 400 && error?.statusCode < 500) {
      return false
    }
    // Retry on 5xx or network errors
    return true
  },
  errorRetryCount: 3,
  errorRetryInterval: 1000,
  dedupingInterval: 2000,
  onError: (error) => {
    handleApiError(error, {
      showToast: true,
      logError: true,
    })
  },
}

// ============================================
// ENDPOINT BUILDERS
// ============================================

const BASE_URL = '/api/v1/scope'

function buildTargetsEndpoint(filters?: ScopeTargetFilters): string {
  const url = `${BASE_URL}/targets`
  if (!filters) return url

  const params = new URLSearchParams()

  // The API reads comma-separated `types` and `statuses`.
  if (filters.target_type) params.set('types', filters.target_type)
  if (filters.status) params.set('statuses', filters.status)
  if (filters.search) params.set('search', filters.search)
  if (filters.page) params.set('page', String(filters.page))
  if (filters.per_page) params.set('per_page', String(filters.per_page))
  if (filters.sort_by) params.set('sort_by', filters.sort_by)
  if (filters.sort_order) params.set('sort_order', filters.sort_order)
  if (filters.include) params.set('include', filters.include)
  if (filters.provider) params.set('provider', filters.provider)

  const queryString = params.toString()
  return queryString ? `${url}?${queryString}` : url
}

function buildExclusionsEndpoint(filters?: ScopeExclusionFilters): string {
  const url = `${BASE_URL}/exclusions`
  if (!filters) return url

  const params = new URLSearchParams()

  if (filters.exclusion_type) params.set('types', filters.exclusion_type)
  if (filters.status) params.set('statuses', filters.status)
  if (filters.search) params.set('search', filters.search)
  if (filters.page) params.set('page', String(filters.page))
  if (filters.per_page) params.set('per_page', String(filters.per_page))
  if (filters.sort_by) params.set('sort_by', filters.sort_by)
  if (filters.sort_order) params.set('sort_order', filters.sort_order)
  if (filters.include) params.set('include', filters.include)

  const queryString = params.toString()
  return queryString ? `${url}?${queryString}` : url
}

// ============================================
// FETCHER FUNCTIONS
// ============================================

async function fetchTargets(url: string): Promise<ApiScopeTargetListResponse> {
  return get<ApiScopeTargetListResponse>(url)
}

async function fetchTarget(url: string): Promise<ApiScopeTarget> {
  return get<ApiScopeTarget>(url)
}

async function fetchExclusions(url: string): Promise<ApiScopeExclusionListResponse> {
  return get<ApiScopeExclusionListResponse>(url)
}

async function fetchExclusion(url: string): Promise<ApiScopeExclusion> {
  return get<ApiScopeExclusion>(url)
}

async function fetchStats(url: string): Promise<ApiScopeStats> {
  return get<ApiScopeStats>(url)
}

// ============================================
// TARGETS HOOKS
// ============================================

/**
 * Fetch scope targets list for current tenant
 *
 * @example
 * ```typescript
 * function TargetsList() {
 *   const { data, error, isLoading } = useScopeTargetsApi({
 *     status: 'active',
 *     type: 'domain'
 *   })
 *
 *   if (isLoading) return <Loading />
 *   if (error) return <Error error={error} />
 *
 *   return (
 *     <ul>
 *       {data?.data.map(target => (
 *         <li key={target.id}>{target.pattern}</li>
 *       ))}
 *     </ul>
 *   )
 * }
 * ```
 */
export function useScopeTargetsApi(filters?: ScopeTargetFilters, config?: SWRConfiguration) {
  const { currentTenant } = useTenant()

  const key = currentTenant ? buildTargetsEndpoint(filters) : null

  return useSWR<ApiScopeTargetListResponse>(key, fetchTargets, { ...defaultConfig, ...config })
}

/** Entry and exclusion counts per status, as GET /scope/{targets,exclusions} count them. */
export interface ScopeStatusCounts {
  targets?: Record<string, number>
  exclusions?: Record<string, number>
  /** The entry counts were asked for and are not known: the read failed or left them out. */
  targetsUnknown: boolean
  /** The same for the exclusion counts. */
  exclusionsUnknown: boolean
  error?: unknown
  isLoading: boolean
}

/**
 * The scope page's counts (the strip, the tab badges, what waits for approval):
 * two requests, each a one-row page with every status counted
 * (include=status_counts), instead of one request per count.
 */
export function useScopeStatusCounts(
  entriesFromList = false,
  exclusionsNeeded = true
): ScopeStatusCounts {
  const { currentTenant } = useTenant()
  // While the entries list is on screen it carries the entry counts itself
  // (include=status_counts, whatever its filters), so the one-row request is
  // not sent a second time.
  const targets = useSWR<ApiScopeTargetListResponse>(
    currentTenant && !entriesFromList
      ? buildTargetsEndpoint({ per_page: 1, include: 'status_counts' })
      : null,
    fetchTargets,
    defaultConfig
  )
  // Exclusion counts show only in the list menu and the approvals badge:
  // read when the page asks (the menu opens, or another list is shown).
  const exclusions = useSWR<ApiScopeExclusionListResponse>(
    currentTenant && exclusionsNeeded
      ? buildExclusionsEndpoint({ per_page: 1, include: 'status_counts' })
      : null,
    fetchExclusions,
    defaultConfig
  )
  return {
    targets: targets.data?.status_counts,
    exclusions: exclusions.data?.status_counts,
    targetsUnknown: countsUnknown(targets),
    exclusionsUnknown: countsUnknown(exclusions),
    error: targets.error ?? exclusions.error,
    isLoading:
      (!entriesFromList && !targets.data && !targets.error) ||
      (exclusionsNeeded && !exclusions.data && !exclusions.error),
  }
}

/** The sum of the counts of these statuses. */
export function sumStatusCounts(counts: Record<string, number> | undefined, statuses: string[]) {
  return statuses.reduce((n, st) => n + (counts?.[st] ?? 0), 0)
}

/**
 * Fetch a single scope target by ID
 */
export function useScopeTargetApi(targetId: string | null, config?: SWRConfiguration) {
  const { currentTenant } = useTenant()

  const key = currentTenant && targetId ? `${BASE_URL}/targets/${targetId}` : null

  return useSWR<ApiScopeTarget>(key, fetchTarget, { ...defaultConfig, ...config })
}

/**
 * Create a new scope target
 */
export function useCreateScopeTargetApi() {
  const { currentTenant } = useTenant()

  return useSWRMutation(
    currentTenant ? `${BASE_URL}/targets` : null,
    async (url: string, { arg }: { arg: CreateScopeTargetInput }) => {
      return post<ApiScopeTarget>(url, arg)
    }
  )
}

/**
 * Update a scope target
 */
export function useUpdateScopeTargetApi(targetId: string) {
  const { currentTenant } = useTenant()

  return useSWRMutation(
    currentTenant && targetId ? `${BASE_URL}/targets/${targetId}` : null,
    async (url: string, { arg }: { arg: UpdateScopeTargetInput }) => {
      return put<ApiScopeTarget>(url, arg)
    }
  )
}

/**
 * Delete a scope target
 */
export function useDeleteScopeTargetApi(targetId: string) {
  const { currentTenant } = useTenant()

  return useSWRMutation(
    currentTenant && targetId ? `${BASE_URL}/targets/${targetId}` : null,
    async (url: string) => {
      return del<void>(url)
    }
  )
}

/**
 * Activate a scope target
 */
export function useActivateTargetApi(targetId: string) {
  const { currentTenant } = useTenant()

  return useSWRMutation(
    currentTenant && targetId ? `${BASE_URL}/targets/${targetId}/activate` : null,
    async (url: string) => {
      return post<ApiScopeTarget>(url, {})
    }
  )
}

/**
 * Deactivate a scope target
 */
export function useDeactivateTargetApi(targetId: string) {
  const { currentTenant } = useTenant()

  return useSWRMutation(
    currentTenant && targetId ? `${BASE_URL}/targets/${targetId}/deactivate` : null,
    async (url: string) => {
      return post<ApiScopeTarget>(url, {})
    }
  )
}

/**
 * Bulk delete scope targets
 */
export function useBulkDeleteTargetsApi() {
  const { currentTenant } = useTenant()

  return useSWRMutation(
    currentTenant ? `${BASE_URL}/targets/bulk/delete` : null,
    async (url: string, { arg }: { arg: BulkDeleteTargetsInput }) => {
      return post<BulkOperationResponse>(url, arg)
    }
  )
}

/**
 * Bulk update scope targets
 */
export function useBulkUpdateTargetsApi() {
  const { currentTenant } = useTenant()

  return useSWRMutation(
    currentTenant ? `${BASE_URL}/targets/bulk` : null,
    async (url: string, { arg }: { arg: BulkUpdateTargetsInput }) => {
      return post<BulkOperationResponse>(url, arg)
    }
  )
}

// ============================================
// EXCLUSIONS HOOKS
// ============================================

/**
 * Fetch scope exclusions list for current tenant
 */
export function useScopeExclusionsApi(filters?: ScopeExclusionFilters, config?: SWRConfiguration) {
  const { currentTenant } = useTenant()

  const key = currentTenant ? buildExclusionsEndpoint(filters) : null

  return useSWR<ApiScopeExclusionListResponse>(key, fetchExclusions, {
    ...defaultConfig,
    ...config,
  })
}

/**
 * Fetch a single scope exclusion by ID
 */
export function useScopeExclusionApi(exclusionId: string | null, config?: SWRConfiguration) {
  const { currentTenant } = useTenant()

  const key = currentTenant && exclusionId ? `${BASE_URL}/exclusions/${exclusionId}` : null

  return useSWR<ApiScopeExclusion>(key, fetchExclusion, { ...defaultConfig, ...config })
}

/**
 * Create a new scope exclusion
 */
export function useCreateScopeExclusionApi() {
  const { currentTenant } = useTenant()

  return useSWRMutation(
    currentTenant ? `${BASE_URL}/exclusions` : null,
    async (url: string, { arg }: { arg: CreateScopeExclusionInput }) => {
      return post<ApiScopeExclusion>(url, arg)
    }
  )
}

/**
 * Update a scope exclusion
 */
export function useUpdateScopeExclusionApi(exclusionId: string) {
  const { currentTenant } = useTenant()

  return useSWRMutation(
    currentTenant && exclusionId ? `${BASE_URL}/exclusions/${exclusionId}` : null,
    async (url: string, { arg }: { arg: UpdateScopeExclusionInput }) => {
      return put<ApiScopeExclusion>(url, arg)
    }
  )
}

/**
 * Delete a scope exclusion
 */
export function useDeleteScopeExclusionApi(exclusionId: string) {
  const { currentTenant } = useTenant()

  return useSWRMutation(
    currentTenant && exclusionId ? `${BASE_URL}/exclusions/${exclusionId}` : null,
    async (url: string) => {
      return del<void>(url)
    }
  )
}

/**
 * Approve a scope exclusion
 */
export function useApproveExclusionApi(exclusionId: string) {
  const { currentTenant } = useTenant()

  return useSWRMutation(
    currentTenant && exclusionId ? `${BASE_URL}/exclusions/${exclusionId}/approve` : null,
    async (url: string) => {
      return post<ApiScopeExclusion>(url, {})
    }
  )
}

/**
 * Activate a scope exclusion
 */
export function useActivateExclusionApi(exclusionId: string) {
  const { currentTenant } = useTenant()

  return useSWRMutation(
    currentTenant && exclusionId ? `${BASE_URL}/exclusions/${exclusionId}/activate` : null,
    async (url: string) => {
      return post<ApiScopeExclusion>(url, {})
    }
  )
}

/**
 * Deactivate a scope exclusion
 */
export function useDeactivateExclusionApi(exclusionId: string) {
  const { currentTenant } = useTenant()

  return useSWRMutation(
    currentTenant && exclusionId ? `${BASE_URL}/exclusions/${exclusionId}/deactivate` : null,
    async (url: string) => {
      return post<ApiScopeExclusion>(url, {})
    }
  )
}

/**
 * Bulk delete scope exclusions
 */
export function useBulkDeleteExclusionsApi() {
  const { currentTenant } = useTenant()

  return useSWRMutation(
    currentTenant ? `${BASE_URL}/exclusions/bulk/delete` : null,
    async (url: string, { arg }: { arg: BulkDeleteExclusionsInput }) => {
      return post<BulkOperationResponse>(url, arg)
    }
  )
}

// ============================================
// STATS HOOK
// ============================================

/**
 * Fetch scope statistics for current tenant
 */
export function useScopeStatsApi(config?: SWRConfiguration) {
  const { currentTenant } = useTenant()

  const key = currentTenant ? `${BASE_URL}/stats` : null

  return useSWR<ApiScopeStats>(key, fetchStats, { ...defaultConfig, ...config })
}

// ============================================
// CHECK SCOPE HOOK
// ============================================

/**
 * Check if a value is in scope
 */
export function useCheckScopeApi() {
  const { currentTenant } = useTenant()

  return useSWRMutation(
    currentTenant ? `${BASE_URL}/check` : null,
    async (url: string, { arg }: { arg: CheckScopeInput }) => {
      return post<ApiCheckScopeResponse>(url, arg)
    }
  )
}

// ============================================
// ENTRY DECISIONS (RFC-054 §6.1)
//
// Widening routes (create as an approver, approve, activate, a later expiry
// or a higher tier) answer 403 STEP_UP_REQUIRED until the session
// re-authenticated; the shared client opens the re-authentication dialog and
// retries once, so callers only see the final result.
// ============================================

/**
 * A change that was refused because somebody else changed the entry first:
 * the lists are loaded again before the page says so.
 */
async function reloadIfChanged<T>(change: Promise<T>): Promise<T> {
  try {
    return await change
  } catch (err) {
    if (isScopeEntryChanged(err)) await invalidateScopeCache()
    throw err
  }
}

/** POST /scope/targets: an entry (approver) or a request (member). */
export function createScopeTarget(input: CreateScopeTargetInput) {
  return post<ApiScopeTarget>(`${BASE_URL}/targets`, input)
}

/**
 * POST /scope/targets/bulk (scope:write): up to 200 permanent entries in one
 * request, one step-up for the batch; every item answers created, exists or
 * refused (RFC-054 §14).
 */
export function createScopeTargetsBulk(input: BulkCreateScopeTargetsInput) {
  return post<ApiBulkScopeTargetsResponse>(`${BASE_URL}/targets/bulk`, input)
}

/** POST /scope/targets/{id}/sensor (sensors:zones:write): the sensor of a private range. */
export function chooseScopeSensor(id: string, sensorId: string) {
  return post<ApiScopeTarget>(`${BASE_URL}/targets/${encodeURIComponent(id)}/sensor`, {
    sensor_id: sensorId,
  })
}

/** POST /scope/targets/{id}/approve (scope:approve, step-up). */
export function approveScopeTarget(id: string) {
  return reloadIfChanged(
    post<ApiScopeTarget>(`${BASE_URL}/targets/${encodeURIComponent(id)}/approve`, {})
  )
}

/**
 * POST /scope/targets/{id}/self-approve (scope:approve): an owner approves
 * their own pending entry when no other approver exists, with a reason and a
 * re-verification of the session with any factor (403 STEP_UP_REQUIRED until
 * then; an authenticator code may still be sent, RFC-054 §7).
 */
export function selfApproveScopeTarget(id: string, input: { reason: string; totp_code?: string }) {
  return reloadIfChanged(
    post<ApiScopeTarget>(`${BASE_URL}/targets/${encodeURIComponent(id)}/self-approve`, input)
  )
}

/** POST /scope/targets/{id}/remind (scope:write): at most once an hour. */
export function remindScopeApprovers(id: string) {
  return post<{ reminded: number; reminded_at?: string; can_remind_at: string }>(
    `${BASE_URL}/targets/${encodeURIComponent(id)}/remind`,
    {}
  )
}

/**
 * POST /scope/targets/{id}/attest (scope:approve): an active T2 entry keeps
 * intrusive probes for another period (RFC-054 §12.5).
 */
export function attestScopeTarget(id: string) {
  return reloadIfChanged(
    post<ApiScopeTarget>(`${BASE_URL}/targets/${encodeURIComponent(id)}/attest`, {})
  )
}

/** POST /scope/targets/{id}/reject (scope:approve). */
export function rejectScopeTarget(id: string) {
  return reloadIfChanged(
    post<ApiScopeTarget>(`${BASE_URL}/targets/${encodeURIComponent(id)}/reject`, {})
  )
}

/** POST /scope/targets/{id}/activate (widening) or /deactivate (narrowing). */
export function setScopeTargetActive(id: string, active: boolean) {
  const action = active ? 'activate' : 'deactivate'
  return reloadIfChanged(
    post<ApiScopeTarget>(`${BASE_URL}/targets/${encodeURIComponent(id)}/${action}`, {})
  )
}

/** Most entries one bulk change takes (the server's limit). */
export const MAX_BULK_ENTRIES = 200

/**
 * POST /scope/targets/bulk/actions: one action on up to 200 entries, each
 * through the rules of a change of that one entry; per-entry results. A
 * widening batch asks for re-authentication once (the shared client).
 */
export function bulkScopeTargetAction(input: BulkScopeTargetActionInput) {
  return post<ApiBulkScopeTargetActionResponse>(`${BASE_URL}/targets/bulk/actions`, input)
}

/** POST /scope/targets/bulk/preview: the visible assets a change moves; saves nothing. */
export function previewBulkScopeTargets(action: BulkScopeTargetPreviewAction, ids: string[]) {
  return post<ApiBulkScopeTargetPreview>(`${BASE_URL}/targets/bulk/preview`, {
    action,
    target_ids: ids,
  })
}

/** POST /scope/targets/bulk/delete (at most 100 ids a request: sent in chunks). */
export async function bulkDeleteScopeTargets(ids: string[]) {
  let affected = 0
  for (let i = 0; i < ids.length; i += 100) {
    const r = await post<BulkOperationResponse>(`${BASE_URL}/targets/bulk/delete`, {
      target_ids: ids.slice(i, i + 100),
    })
    affected += r?.affected_count ?? 0
  }
  return affected
}

/**
 * Every entry the list's filters match, up to `max`, read page by page (the
 * "select all N that match" of the bulk bar).
 */
export async function fetchMatchingScopeTargets(
  filters: Omit<ScopeTargetFilters, 'page' | 'per_page' | 'include'>,
  max = MAX_BULK_ENTRIES
): Promise<ApiScopeTarget[]> {
  const out: ApiScopeTarget[] = []
  for (let page = 1; out.length < max; page++) {
    const res = await get<ApiScopeTargetListResponse>(
      buildTargetsEndpoint({ ...filters, page, per_page: 100 })
    )
    const rows = res?.data ?? []
    out.push(...rows)
    if (rows.length < 100) break
  }
  return out.slice(0, max)
}

/** GET /scope/targets/providers: the shared provider filter's options. */
/** GET /scope/targets/providers; `enabled` false skips the request (loaded when the filters open). */
export function useScopeTargetProvidersApi(enabled = true, config?: SWRConfiguration) {
  const { currentTenant } = useTenant()
  return useSWR<ApiScopeProviderCounts>(
    currentTenant && enabled ? `${BASE_URL}/targets/providers` : null,
    (url: string) => get<ApiScopeProviderCounts>(url),
    { ...defaultConfig, ...config }
  )
}

/** PUT /scope/targets/{id} */
export function updateScopeTarget(id: string, input: UpdateScopeTargetInput) {
  return reloadIfChanged(
    put<ApiScopeTarget>(`${BASE_URL}/targets/${encodeURIComponent(id)}`, input)
  )
}

/** POST /scope/targets/{id}/replace/preview: what a replacement would do; saves nothing. */
export function previewReplaceScopeTarget(id: string, input: ReplaceScopeTargetInput) {
  return post<ApiScopeReplace>(
    `${BASE_URL}/targets/${encodeURIComponent(id)}/replace/preview`,
    input
  )
}

/**
 * POST /scope/targets/{id}/replace: a new entry with the new pattern takes the
 * old one's place (approvals and step-up of a new entry; the shared client
 * handles step-up).
 */
export function replaceScopeTarget(id: string, input: ReplaceScopeTargetInput) {
  return reloadIfChanged(
    post<ApiScopeReplace>(`${BASE_URL}/targets/${encodeURIComponent(id)}/replace`, input)
  )
}

// ============================================
// EXCLUSION DECISIONS (RFC-054 §6.2)
//
// Lifting an exclusion (deactivate, remove, an earlier end) widens scope and
// needs the exclusion-approve permission and step-up; the shared client
// handles step-up. Approving needs someone other than the requester.
// ============================================

export function createScopeExclusion(input: CreateScopeExclusionInput) {
  return post<ApiScopeExclusion>(`${BASE_URL}/exclusions`, input)
}

export function updateScopeExclusion(id: string, input: UpdateScopeExclusionInput) {
  return reloadIfChanged(
    put<ApiScopeExclusion>(`${BASE_URL}/exclusions/${encodeURIComponent(id)}`, input)
  )
}

/** The body of putting an exclusion into effect: critical findings it closes were confirmed. */
const confirmBody = (confirmCritical: boolean) =>
  confirmCritical ? { confirm_critical: true } : {}

export function decideScopeExclusion(id: string, approve: boolean, confirmCritical = false) {
  const action = approve ? 'approve' : 'reject'
  return reloadIfChanged(
    post<ApiScopeExclusion>(
      `${BASE_URL}/exclusions/${encodeURIComponent(id)}/${action}`,
      confirmBody(confirmCritical)
    )
  )
}

export function setScopeExclusionActive(id: string, active: boolean, confirmCritical = false) {
  const action = active ? 'activate' : 'deactivate'
  return reloadIfChanged(
    post<ApiScopeExclusion>(
      `${BASE_URL}/exclusions/${encodeURIComponent(id)}/${action}`,
      confirmBody(confirmCritical)
    )
  )
}

/**
 * PUT /scope/exclusions/{id}/testing: how a path exclusion may be tested.
 * Needs the exclusion-approve permission and step-up; audited, and every
 * administrator is notified. It never widens scope beyond the organization's
 * in-scope assets.
 */
export function setScopeExclusionTesting(id: string, input: SetExclusionTestingInput) {
  return put<ApiScopeExclusion & PathExclusionFields>(
    `${BASE_URL}/exclusions/${encodeURIComponent(id)}/testing`,
    input
  )
}

export function deleteScopeExclusion(id: string) {
  return reloadIfChanged(del<void>(`${BASE_URL}/exclusions/${encodeURIComponent(id)}`))
}

// ============================================
// SETTINGS (RFC-054 §6.3)
// ============================================

const SETTINGS_URL = `${BASE_URL}/settings`

/** GET /scope/settings (scope:read). */
export function useScopeSettingsApi(enabled = true, config?: SWRConfiguration) {
  const { currentTenant } = useTenant()
  const key = currentTenant && enabled ? SETTINGS_URL : null
  return useSWR<ApiScopeSettings>(key, (url: string) => get<ApiScopeSettings>(url), {
    ...defaultConfig,
    // A member without scope:read gets 403; the caller hides what needs it.
    onError: () => undefined,
    ...config,
  })
}

/** PUT /scope/settings (scope:approve, step-up). */
export function updateScopeSettings(input: UpdateScopeSettingsInput) {
  return put<ApiScopeSettings>(SETTINGS_URL, input)
}

/** PUT /scope/settings/intrusive: owner only, with a reason (RFC-054 §12.4). */
export function updateScopeIntrusiveSettings(input: {
  t2_max_duration: ScopeT2MaxDuration
  t2_attestation_days?: number
  reason: string
}) {
  return put<ApiScopeSettings>(`${SETTINGS_URL}/intrusive`, input)
}

// ============================================
// PROVIDER SHARED ADDRESSES (the Scope page card)
// ============================================

const PROVIDERS_URL = `${BASE_URL}/provider-addresses`

/** GET /scope/provider-addresses (scope:read): what is left to decide, per provider. */
export function useScopeProviderAddresses(enabled = true, config?: SWRConfiguration) {
  const { currentTenant } = useTenant()
  const key = currentTenant && enabled ? PROVIDERS_URL : null
  return useSWR<ApiScopeProviderAddresses>(
    key,
    (url: string) => get<ApiScopeProviderAddresses>(url),
    {
      ...defaultConfig,
      // The card is optional: a failed read hides it instead of a toast.
      onError: () => undefined,
      ...config,
    }
  )
}

/**
 * POST /scope/provider-addresses/move (scope:write): the provider's listed
 * entries become exclusions and are turned off. `preview` counts only.
 */
export function moveScopeProviderAddresses(provider: string, preview = false) {
  return post<ApiScopeProviderMove>(`${PROVIDERS_URL}/move`, { provider, preview })
}

/**
 * POST /scope/provider-addresses/keep (scope:write, step-up: the client asks
 * the person to confirm their identity and retries).
 */
export function keepScopeProviderAddresses(provider: string) {
  return post<ApiScopeProviderKeep>(`${PROVIDERS_URL}/keep`, { provider })
}

// ============================================
// CACHE UTILITIES
// ============================================

/**
 * Invalidate all scope-related caches
 */
export async function invalidateScopeCache() {
  const { mutate } = await import('@/lib/swr-mutate')
  await mutate((key) => typeof key === 'string' && key.includes('/scope'), undefined, {
    revalidate: true,
  })
}

/** After a choice of sensor was saved or applied: the scan zones changed too. */
export async function invalidateScopeAndZonesCache() {
  await Promise.all([invalidateScopeCache(), invalidateScanZonesCache()])
}

/**
 * Invalidate scope targets cache
 */
export async function invalidateScopeTargetsCache() {
  const { mutate } = await import('@/lib/swr-mutate')
  await mutate((key) => typeof key === 'string' && key.includes('/scope/targets'), undefined, {
    revalidate: true,
  })
}

/**
 * Invalidate scope exclusions cache
 */
export async function invalidateScopeExclusionsCache() {
  const { mutate } = await import('@/lib/swr-mutate')
  await mutate((key) => typeof key === 'string' && key.includes('/scope/exclusions'), undefined, {
    revalidate: true,
  })
}

/**
 * Invalidate scope stats cache
 */
export async function invalidateScopeStatsCache() {
  const { mutate } = await import('@/lib/swr-mutate')
  await mutate((key) => typeof key === 'string' && key.includes('/scope/stats'), undefined, {
    revalidate: true,
  })
}

/**
 * What adding a scope entry does for the caller. Entries need approval only
 * under Strict scan approval (unknown, still loading, counts as Strict): there
 * a member without scope:approve sends a request, when the organization
 * accepts member requests. Everyone else with scope:write adds directly.
 * The server decides; this only words the buttons.
 */
export function useScopeAddMode(enabled = true) {
  const canWrite = useHasPermission(Permission.ScopeWrite)
  const canApprove = useHasPermission(Permission.ScopeApprove)
  const { data: settings, isLoading } = useScopeSettingsApi(enabled)
  const entriesNeedApproval = settings?.approval_policy?.entries_need_approval ?? true
  const isRequest = !canApprove && entriesNeedApproval
  const requestsAllowed = settings?.one_off_targets === 'admins_and_requests'
  return {
    settings,
    isLoading,
    canApprove,
    entriesNeedApproval,
    isRequest,
    requestsAllowed,
    /** The caller may add (or, under Strict, request) an entry. */
    canAdd: canWrite && (!isRequest || requestsAllowed),
  }
}

/** What adding one entry would do (POST /scope/targets/preview); saves nothing. */
export interface ScopeEntryImpact {
  would_confirm: number
  /** Known assets the entry, once in effect, brings into scope; absent when not counted. */
  assets_entering?: number
  /** It would wait for approval by somebody with access to all assets. */
  needs_full_access?: boolean
  /** It would find no further names: the viewer sees only part of the assets. */
  discovery_left_off?: boolean
}

/** Wait this long after the last keystroke before asking (the preview shares the scope check limit). */
const ENTRY_IMPACT_DELAY_MS = 600

/**
 * The impact of one entry being composed: asked once typing pauses, only
 * while `enabled` (one valid value, a dialog open, a member who may add).
 * A failed or limited read shows nothing, never a guessed zero.
 */
export function useScopeEntryImpact(targetType: string, pattern: string, enabled: boolean) {
  const { currentTenant } = useTenant()
  const [settled, setSettled] = useState<{ targetType: string; pattern: string } | null>(null)
  useEffect(() => {
    if (!enabled || !pattern) {
      setSettled(null)
      return
    }
    const id = window.setTimeout(() => setSettled({ targetType, pattern }), ENTRY_IMPACT_DELAY_MS)
    return () => window.clearTimeout(id)
  }, [enabled, targetType, pattern])
  const key =
    currentTenant && settled && settled.pattern === pattern && settled.targetType === targetType
      ? ['scope-entry-impact', currentTenant.id, settled.targetType, settled.pattern]
      : null
  const { data, isLoading } = useSWR<ScopeEntryImpact>(
    key,
    () =>
      post<ScopeEntryImpact>(`${BASE_URL}/targets/preview`, {
        target_type: targetType,
        pattern,
      }),
    { revalidateOnFocus: false, shouldRetryOnError: false, dedupingInterval: 60_000 }
  )
  return {
    assetsEntering: key ? data?.assets_entering : undefined,
    needsFullAccess: !!key && !!data?.needs_full_access,
    discoveryLeftOff: !!key && !!data?.discovery_left_off,
    isLoading: !!key && isLoading,
  }
}

/** Kinds that can be a private address or range. */
const ADDRESS_KINDS = ['ip_address', 'ip_range', 'cidr']
/** The endpoint's limit per request. */
const REACH_BATCH = 200

/**
 * Which values about to be added are private ranges that no sensor reaches
 * (missing), or that no scan zone can hold in one piece (tooWide). Asked once
 * typing settles, and only when a value is an address or a range.
 */
export function useScopeReach(items: BulkScopeTargetItemInput[], enabled: boolean) {
  const { currentTenant } = useTenant()
  const wanted = enabled
    ? JSON.stringify(
        items
          .filter((i) => i.pattern && ADDRESS_KINDS.includes(i.target_type))
          .map((i) => ({ target_type: i.target_type, pattern: i.pattern }))
      )
    : '[]'
  const [settled, setSettled] = useState('[]')
  useEffect(() => {
    if (wanted === '[]') {
      setSettled('[]')
      return
    }
    const id = window.setTimeout(() => setSettled(wanted), ENTRY_IMPACT_DELAY_MS)
    return () => window.clearTimeout(id)
  }, [wanted])
  const { data } = useSWR(
    currentTenant && settled !== '[]' && settled === wanted
      ? `${BASE_URL}/targets/reach#${settled}`
      : null,
    async () => {
      const list = JSON.parse(settled) as BulkScopeTargetItemInput[]
      const states: string[] = []
      for (let i = 0; i < list.length; i += REACH_BATCH) {
        const res = await post<ApiScopeReach>(`${BASE_URL}/targets/reach`, {
          items: list.slice(i, i + REACH_BATCH),
        })
        states.push(...(res?.sensor ?? []))
      }
      return states
    },
    { revalidateOnFocus: false, shouldRetryOnError: false, dedupingInterval: 5_000 }
  )
  return { missing: !!data?.includes('missing'), tooWide: !!data?.includes('too_wide') }
}
