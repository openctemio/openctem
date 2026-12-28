/**
 * Integrations API Hooks
 *
 * SWR hooks for fetching and mutating integrations from backend.
 * Supports all integration types: SCM, Security, Cloud, Ticketing, Notification.
 *
 * Tenant is determined from JWT token (token-based tenant)
 */

'use client'

import useSWR, { type SWRConfiguration } from 'swr'
import useSWRMutation from 'swr/mutation'
import { get, post, put, del } from '@/lib/api/client'
import { handleApiError } from '@/lib/api/error-handler'
import { readAllPages } from '@/lib/read-all-pages'
import { useTenant } from '@/context/tenant-provider'
import { useTenantModules } from './use-tenant-modules'
import type {
  Integration,
  IntegrationListFilters,
  CreateIntegrationRequest,
  UpdateIntegrationRequest,
  TestCredentialsRequest,
  TestCredentialsResponse,
  ListSCMRepositoriesResponse,
  CreateNotificationIntegrationRequest,
  TestNotificationResponse,
  NotificationEventsResponse,
} from '../types/integration.types'

// ============================================
// API RESPONSE TYPES
// ============================================

interface IntegrationListResponse {
  data: Integration[]
  total: number
  page: number
  per_page: number
  total_pages: number
}

interface SCMIntegrationsResponse {
  data: Integration[]
}

interface NotificationIntegrationsResponse {
  data: Integration[]
}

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

const BASE_URL = '/api/v1/integrations'

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

/** An integration id read from the address: the id when it is a UUID, else ''. */
export function integrationIdFromParam(value: string | null | undefined): string {
  return value && UUID_RE.test(value) ? value : ''
}

function buildIntegrationsEndpoint(filters?: IntegrationListFilters): string {
  if (!filters) return BASE_URL

  const params = new URLSearchParams()

  if (filters.category) params.set('category', filters.category)
  if (filters.provider) params.set('provider', filters.provider)
  if (filters.status) params.set('status', filters.status)
  if (filters.search) params.set('search', filters.search)
  if (filters.page) params.set('page', String(filters.page))
  if (filters.per_page) params.set('per_page', String(filters.per_page))
  if (filters.sort) params.set('sort', filters.sort)
  if (filters.order) params.set('order', filters.order)

  const queryString = params.toString()
  return queryString ? `${BASE_URL}?${queryString}` : BASE_URL
}

function buildRepositoriesEndpoint(
  integrationId: string,
  options?: { search?: string; page?: number; per_page?: number }
): string {
  const url = `${BASE_URL}/${encodeURIComponent(integrationId)}/repositories`
  if (!options) return url

  const params = new URLSearchParams()
  if (options.search) params.set('search', options.search)
  if (options.page) params.set('page', String(options.page))
  if (options.per_page) params.set('per_page', String(options.per_page))

  const queryString = params.toString()
  return queryString ? `${url}?${queryString}` : url
}

// ============================================
// FETCHER FUNCTIONS
// ============================================

async function fetchIntegrations(url: string): Promise<IntegrationListResponse> {
  return get<IntegrationListResponse>(url)
}

async function fetchIntegration(url: string): Promise<Integration> {
  return get<Integration>(url)
}

async function fetchSCMIntegrations(url: string): Promise<SCMIntegrationsResponse> {
  return get<SCMIntegrationsResponse>(url)
}

async function fetchRepositories(url: string): Promise<ListSCMRepositoriesResponse> {
  return get<ListSCMRepositoriesResponse>(url)
}

// ============================================
// LIST HOOKS
// ============================================

/**
 * Fetch integrations list for current tenant
 *
 * @example
 * ```typescript
 * function IntegrationsList() {
 *   const { data, error, isLoading } = useIntegrationsApi({
 *     category: 'scm',
 *     status: 'connected'
 *   })
 *
 *   if (isLoading) return <Loading />
 *   if (error) return <Error error={error} />
 *
 *   return (
 *     <ul>
 *       {data?.data.map(integration => (
 *         <li key={integration.id}>{integration.name}</li>
 *       ))}
 *     </ul>
 *   )
 * }
 * ```
 */
export function useIntegrationsApi(filters?: IntegrationListFilters, config?: SWRConfiguration) {
  const { currentTenant } = useTenant()

  const key = currentTenant ? buildIntegrationsEndpoint(filters) : null

  return useSWR<IntegrationListResponse>(key, fetchIntegrations, {
    ...defaultConfig,
    ...config,
  })
}

/**
 * Every integration of a filter, all pages read (a list of connections is
 * never cut at the first page). Same shape as `useIntegrationsApi`, with
 * `data.data` holding all rows.
 */
export function useAllIntegrationsApi(
  filters: Omit<IntegrationListFilters, 'page' | 'per_page'>,
  config?: SWRConfiguration
) {
  const { currentTenant } = useTenant()
  const key = currentTenant ? `${buildIntegrationsEndpoint(filters)}#all` : null
  return useSWR<IntegrationListResponse>(
    key,
    async () => {
      const rows = await readAllPages(async (page, perPage) => {
        const res = await get<IntegrationListResponse>(
          buildIntegrationsEndpoint({ ...filters, page, per_page: perPage })
        )
        return { data: res.data ?? [], total: res.total ?? 0 }
      })
      return { data: rows, total: rows.length, page: 1, per_page: rows.length, total_pages: 1 }
    },
    { ...defaultConfig, ...config }
  )
}

/**
 * Fetch SCM integrations with their extensions
 */
export function useSCMIntegrationsApi(config?: SWRConfiguration) {
  const { currentTenant } = useTenant()
  const { isLoading: modulesLoading } = useTenantModules()

  // Integrations are always on: wait for the module list, then fetch.
  const key = currentTenant && !modulesLoading ? `${BASE_URL}/scm` : null

  return useSWR<SCMIntegrationsResponse>(key, fetchSCMIntegrations, {
    ...defaultConfig,
    ...config,
  })
}

/**
 * Fetch a single integration by ID
 */
export function useIntegrationApi(integrationId: string | null, config?: SWRConfiguration) {
  const { currentTenant } = useTenant()

  const key =
    currentTenant && integrationId ? `${BASE_URL}/${encodeURIComponent(integrationId)}` : null

  return useSWR<Integration>(key, fetchIntegration, { ...defaultConfig, ...config })
}

// ============================================
// MUTATION HOOKS
// ============================================

/**
 * Create a new integration
 */
export function useCreateIntegrationApi() {
  const { currentTenant } = useTenant()

  return useSWRMutation(
    currentTenant ? BASE_URL : null,
    async (url: string, { arg }: { arg: CreateIntegrationRequest }) => {
      return post<Integration>(url, arg)
    }
  )
}

/**
 * Update an integration
 */
export function useUpdateIntegrationApi(integrationId: string) {
  const { currentTenant } = useTenant()

  return useSWRMutation(
    currentTenant && integrationId ? `${BASE_URL}/${encodeURIComponent(integrationId)}` : null,
    async (url: string, { arg }: { arg: UpdateIntegrationRequest }) => {
      return put<Integration>(url, arg)
    }
  )
}

/**
 * Delete an integration
 */
export function useDeleteIntegrationApi(integrationId: string) {
  const { currentTenant } = useTenant()

  return useSWRMutation(
    currentTenant && integrationId ? `${BASE_URL}/${encodeURIComponent(integrationId)}` : null,
    async (url: string) => {
      return del<void>(url)
    }
  )
}

/**
 * Test an integration connection
 */
export function useTestIntegrationApi(integrationId: string) {
  const { currentTenant } = useTenant()

  return useSWRMutation(
    currentTenant && integrationId ? `${BASE_URL}/${encodeURIComponent(integrationId)}/test` : null,
    async (url: string) => {
      return post<Integration>(url, {})
    }
  )
}

/**
 * Sync an integration (trigger data refresh)
 */
export function useSyncIntegrationApi(integrationId: string) {
  const { currentTenant } = useTenant()

  return useSWRMutation(
    currentTenant && integrationId ? `${BASE_URL}/${encodeURIComponent(integrationId)}/sync` : null,
    async (url: string) => {
      return post<Integration>(url, {})
    }
  )
}

/**
 * Enable a disabled integration
 */
export function useEnableIntegrationApi(integrationId: string) {
  const { currentTenant } = useTenant()

  return useSWRMutation(
    currentTenant && integrationId
      ? `${BASE_URL}/${encodeURIComponent(integrationId)}/enable`
      : null,
    async (url: string) => {
      return post<Integration>(url, {})
    }
  )
}

/**
 * Disable an integration
 */
export function useDisableIntegrationApi(integrationId: string) {
  const { currentTenant } = useTenant()

  return useSWRMutation(
    currentTenant && integrationId
      ? `${BASE_URL}/${encodeURIComponent(integrationId)}/disable`
      : null,
    async (url: string) => {
      return post<Integration>(url, {})
    }
  )
}

/**
 * "Disconnect and keep history" for a ticketing connection
 * (POST /integrations/{id}/disconnect, integrations:manage plus step-up): it
 * stops for good, its credentials are removed, its issue links stay.
 */
export function useDisconnectIntegrationApi(integrationId: string) {
  const { currentTenant } = useTenant()

  return useSWRMutation(
    currentTenant && integrationId
      ? `${BASE_URL}/${encodeURIComponent(integrationId)}/disconnect`
      : null,
    async (url: string) => {
      return post<Integration>(url, {})
    }
  )
}

/**
 * Resume a Tenable.sc connector's stalled license rotation
 * (POST /integrations/{id}/coverage/reactivate, integrations:manage). Returns the
 * integration.
 */
export function useResumeCoverageRotationApi(integrationId: string) {
  const { currentTenant } = useTenant()

  return useSWRMutation(
    currentTenant && integrationId
      ? `${BASE_URL}/${encodeURIComponent(integrationId)}/coverage/reactivate`
      : null,
    async (url: string) => {
      return post<Integration>(url, {})
    }
  )
}

/**
 * Let what a held connector syncs be added to scope
 * (POST /integrations/{id}/scope/approve, integrations:manage and access to
 * all assets). `scope_held_at` is the one shown: a connector changed since
 * then is not confirmed.
 */
export function useConfirmConnectorScopeApi(integrationId: string) {
  const { currentTenant } = useTenant()

  return useSWRMutation(
    currentTenant && integrationId
      ? `${BASE_URL}/${encodeURIComponent(integrationId)}/scope/approve`
      : null,
    async (url: string, { arg }: { arg: { scope_held_at: string } }) => {
      return post<Integration>(url, arg)
    }
  )
}

/**
 * The tenant's Tenable.sc connectors (security integrations, filtered by the
 * caller). Pass `enabled=false` to skip the call (no integrations:read): a
 * refusal here is never shown, the actions that need it just stay hidden.
 */
export function useSecurityIntegrationsApi(enabled = true) {
  const { currentTenant } = useTenant()
  const key =
    currentTenant && enabled
      ? buildIntegrationsEndpoint({ category: 'security', per_page: 50 })
      : null

  return useSWR<IntegrationListResponse>(key, fetchIntegrations, {
    ...defaultConfig,
    onError: () => undefined,
  })
}

/** Why "This platform" cannot be chosen for a Tenable.sc connector. */
export type TenableScPlatformReason =
  'not_installed' | 'not_enrolled' | 'offline' | 'several_organizations'

/** GET /integrations/tenable-sc/placement: where a Tenable.sc connector may run. */
export interface TenableScPlacement {
  platform: { available: boolean; reason?: TenableScPlatformReason | string }
}

/**
 * Whether the organization may place a Tenable.sc connector on this platform
 * (integrations:read, never cached by the API). Pass `enabled=false` to skip.
 */
export function useTenableScPlacementApi(enabled = true) {
  const { currentTenant } = useTenant()
  const key = currentTenant && enabled ? `${BASE_URL}/tenable-sc/placement` : null
  return useSWR<TenableScPlacement>(key, (url: string) => get<TenableScPlacement>(url), {
    ...defaultConfig,
    revalidateOnFocus: false,
    onError: () => undefined,
  })
}

/** The run a "scan now" started (the API's run response, the fields used here). */
export interface ConnectorScanNowRun {
  id: string
  status: string
}

/**
 * Scan inventory assets now through a Tenable.sc connector
 * (POST /integrations/{id}/scans/run, scans:write). The API reads the assets
 * within the caller's data scope and runs every scan gate.
 */
export function useConnectorScanNowApi() {
  const { currentTenant } = useTenant()

  return useSWRMutation(
    currentTenant ? `${BASE_URL}/scans/run` : null,
    async (_key: string, { arg }: { arg: { integrationId: string; assetIds: string[] } }) => {
      return post<ConnectorScanNowRun>(
        `${BASE_URL}/${encodeURIComponent(arg.integrationId)}/scans/run`,
        { asset_ids: arg.assetIds }
      )
    }
  )
}

/**
 * Test credentials without creating an integration
 */
export function useTestCredentialsApi() {
  const { currentTenant } = useTenant()

  return useSWRMutation(
    currentTenant ? `${BASE_URL}/test-credentials` : null,
    async (url: string, { arg }: { arg: TestCredentialsRequest }) => {
      return post<TestCredentialsResponse>(url, arg)
    }
  )
}

// ============================================
// TICKETING HOOKS (Jira-specific)
// ============================================

/** A Jira project as surfaced by the destination-project picker. */
export interface JiraProjectRef {
  id: string
  key: string
  name: string
}

interface JiraProjectsResponse {
  projects: JiraProjectRef[]
}

/**
 * Fetch the Jira projects one connection can see. A dialog about a connection
 * always names it: without `integrationId` the default connection answers,
 * which is another site when the organization has several. Pass `enabled=false`
 * to skip the call (e.g. the connection is not known yet). Does not retry on
 * error: a 404 here just means "no connected Jira integration" and the UI
 * falls back to a manual key input.
 */
export function useJiraProjectsApi(enabled = true, integrationId?: string) {
  const { currentTenant } = useTenant()

  const path = integrationId
    ? `/${encodeURIComponent(integrationId)}/jira/projects`
    : '/jira/projects'
  const key = currentTenant && enabled ? `${BASE_URL}${path}` : null

  return useSWR<JiraProjectsResponse>(key, (u: string) => get<JiraProjectsResponse>(u), {
    ...defaultConfig,
    shouldRetryOnError: false,
    onError: () => {
      /* swallow — picker degrades to manual entry */
    },
  })
}

// ============================================
// REPOSITORY HOOKS (SCM-specific)
// ============================================

/**
 * Fetch repositories from an SCM integration
 */
export function useIntegrationRepositoriesApi(
  integrationId: string | null,
  options?: { search?: string; page?: number; per_page?: number },
  config?: SWRConfiguration
) {
  const { currentTenant } = useTenant()

  const key =
    currentTenant && integrationId ? buildRepositoriesEndpoint(integrationId, options) : null

  return useSWR<ListSCMRepositoriesResponse>(key, fetchRepositories, {
    ...defaultConfig,
    ...config,
  })
}

// ============================================
// NOTIFICATION HOOKS
// ============================================

async function fetchNotificationIntegrations(
  url: string
): Promise<NotificationIntegrationsResponse> {
  return get<NotificationIntegrationsResponse>(url)
}

/**
 * Fetch notification integrations with their extensions
 */
export function useNotificationIntegrationsApi(config?: SWRConfiguration) {
  const { currentTenant } = useTenant()

  const key = currentTenant ? `${BASE_URL}/notifications` : null

  return useSWR<NotificationIntegrationsResponse>(key, fetchNotificationIntegrations, {
    ...defaultConfig,
    ...config,
  })
}

/**
 * Create a new notification integration
 */
export function useCreateNotificationIntegrationApi() {
  const { currentTenant } = useTenant()

  return useSWRMutation(
    currentTenant ? `${BASE_URL}/notifications` : null,
    async (url: string, { arg }: { arg: CreateNotificationIntegrationRequest }) => {
      return post<Integration>(url, arg)
    }
  )
}

/**
 * Test a notification integration
 */
export function useTestNotificationApi(integrationId: string) {
  const { currentTenant } = useTenant()

  return useSWRMutation(
    currentTenant && integrationId
      ? `${BASE_URL}/${encodeURIComponent(integrationId)}/test-notification`
      : null,
    async (url: string) => {
      return post<TestNotificationResponse>(url, {})
    }
  )
}

/**
 * Fetch notification events for an integration (audit trail)
 */
export function useNotificationEventsApi(
  integrationId: string | null,
  options?: { limit?: number; offset?: number },
  config?: SWRConfiguration
) {
  const { currentTenant } = useTenant()

  // Build URL with query params
  let url = integrationId
    ? `${BASE_URL}/${encodeURIComponent(integrationId)}/notification-events`
    : null
  if (url) {
    const params = new URLSearchParams()
    // page / per_page (one list convention); callers keep an offset window.
    if (options?.limit) {
      params.set('per_page', options.limit.toString())
      if (options.offset) params.set('page', String(Math.floor(options.offset / options.limit) + 1))
    }
    const queryString = params.toString()
    if (queryString) url += `?${queryString}`
  }

  const key = currentTenant && integrationId ? url : null

  return useSWR<NotificationEventsResponse>(
    key,
    (u: string) => get<NotificationEventsResponse>(u),
    {
      ...defaultConfig,
      ...config,
    }
  )
}

/**
 * Invalidate notification events cache
 */
export async function invalidateNotificationEventsCache(integrationId: string) {
  const { mutate } = await import('@/lib/swr-mutate')
  await mutate(
    (key) =>
      typeof key === 'string' &&
      key.includes(`/integrations/${encodeURIComponent(integrationId)}/notification-events`),
    undefined,
    { revalidate: true }
  )
}

/**
 * Invalidate notification integrations cache
 */
export async function invalidateNotificationIntegrationsCache() {
  const { mutate } = await import('@/lib/swr-mutate')
  await mutate(
    (key) => typeof key === 'string' && key.includes('/integrations/notifications'),
    undefined,
    { revalidate: true }
  )
}

// ============================================
// CACHE UTILITIES
// ============================================

/**
 * Invalidate all integrations-related caches
 */
export async function invalidateIntegrationsCache() {
  const { mutate } = await import('@/lib/swr-mutate')
  await mutate((key) => typeof key === 'string' && key.includes('/integrations'), undefined, {
    revalidate: true,
  })
}

/**
 * Invalidate a specific integration cache
 */
export async function invalidateIntegrationCache(integrationId: string) {
  const { mutate } = await import('@/lib/swr-mutate')
  await mutate(
    (key) =>
      typeof key === 'string' && key.includes(`/integrations/${encodeURIComponent(integrationId)}`),
    undefined,
    { revalidate: true }
  )
}

/**
 * Invalidate SCM integrations cache
 */
export async function invalidateSCMIntegrationsCache() {
  const { mutate } = await import('@/lib/swr-mutate')
  await mutate((key) => typeof key === 'string' && key.includes('/integrations/scm'), undefined, {
    revalidate: true,
  })
}

// ============================================
// INBOUND JIRA WEBHOOK (per integration)
// ============================================

/** How to configure one Jira integration's inbound webhook. The secret is
 *  present only in the response of a rotation: it is shown once. */
export interface JiraWebhookConfig {
  webhook_url: string
  signature_header: string
  has_secret: boolean
  webhook_secret?: string
}

/** The webhook URL and whether a secret is set (never the secret). */
export function useJiraWebhookApi(integrationId: string | null) {
  const { currentTenant } = useTenant()
  const key =
    currentTenant && integrationId
      ? `${BASE_URL}/${encodeURIComponent(integrationId)}/jira-webhook`
      : null
  return useSWR<JiraWebhookConfig>(key, (url: string) => get<JiraWebhookConfig>(url), defaultConfig)
}

/** Generate a new secret; the response carries it once. */
export function useRotateJiraWebhookSecretApi(integrationId: string) {
  const { currentTenant } = useTenant()
  return useSWRMutation(
    currentTenant && integrationId
      ? `${BASE_URL}/${encodeURIComponent(integrationId)}/jira-webhook/secret/rotate`
      : null,
    async (url: string) => post<JiraWebhookConfig>(url, {})
  )
}

/** Store a secret the administrator chose (it is never shown again). */
export function useSetJiraWebhookSecretApi(integrationId: string) {
  const { currentTenant } = useTenant()
  return useSWRMutation(
    currentTenant && integrationId
      ? `${BASE_URL}/${encodeURIComponent(integrationId)}/jira-webhook/secret`
      : null,
    async (url: string, { arg }: { arg: { secret: string } }) => put<JiraWebhookConfig>(url, arg)
  )
}

/** The preview of a channel message (POST /integrations/notifications/preview). */
export interface NotificationPreview {
  headline: string
  severity: string
  lines: { label?: string; value: string }[]
  action_label: string
  text: string
  variables: string[]
}

export interface NotificationPreviewRequest {
  detail_level?: string
  message_template?: string
  event_type?: string
  locale?: string
}

/** Render a channel message from sample data; a bad template is refused (400). */
export function previewNotificationMessage(req: NotificationPreviewRequest) {
  return post<NotificationPreview>(`${BASE_URL}/notifications/preview`, req)
}
