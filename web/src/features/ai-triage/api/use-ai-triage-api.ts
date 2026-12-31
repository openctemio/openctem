'use client'

import useSWR from 'swr'
import useSWRMutation from 'swr/mutation'
import type { SWRConfiguration } from 'swr'

import { get, post } from '@/lib/api/client'
import { useFollow } from '@/lib/api/use-follow'
import { SWR_REFERENCE } from '@/lib/swr-config'
import { handleApiError } from '@/lib/api/error-handler'
import { useBootstrapPending } from '@/context/bootstrap-provider'
import { useTenant } from '@/context/tenant-provider'
import { usePermissionsSafe } from '@/context/permission-provider'
import { useModuleEnabled } from '@/features/integrations/api/use-tenant-modules'
import { Permission } from '@/lib/permissions/constants'
import type {
  AITriageResult,
  AIConfig,
  RequestTriageInput,
  RequestTriageResponse,
  TriageHistoryResponse,
  TriageStatus,
  Exploitability,
  RemediationStep,
  RemediationEffort,
} from '../types'
import type {
  ApiTriageResult,
  ApiRequestTriageResponse,
  ApiTriageHistoryResponse,
  ApiRequestTriageInput,
  ApiAIConfigResponse,
} from './ai-triage-api.types'
import { AI_CONFIG_ENDPOINT, transformAIConfig } from '../lib/ai-config'

// ============================================
// CONFIGURATION
// ============================================

const defaultConfig: SWRConfiguration = {
  revalidateOnFocus: false,
  revalidateOnReconnect: true,
  shouldRetryOnError: (error: { statusCode?: number }) => {
    return error.statusCode !== undefined && error.statusCode >= 500
  },
  errorRetryCount: 3,
  dedupingInterval: 2000,
  onError: (error) => handleApiError(error, { showToast: true, logError: true }),
}

// ============================================
// TRANSFORMERS
// ============================================

/**
 * Transform API triage result to domain type
 */
function transformTriageResult(api: ApiTriageResult): AITriageResult {
  return {
    id: api.id,
    findingId: '', // Not returned by API in single result
    status: api.status as TriageStatus,
    severityAssessment: api.severity_assessment as AITriageResult['severityAssessment'],
    severityJustification: api.severity_justification,
    riskScore: api.risk_score,
    exploitability: api.exploitability as Exploitability | undefined,
    exploitabilityDetails: api.exploitability_details,
    businessImpact: api.business_impact,
    priorityRank: api.priority_rank,
    falsePositiveLikelihood: api.false_positive_likelihood,
    falsePositiveReason: api.false_positive_reason,
    summary: api.summary,
    remediationSteps: api.remediation_steps?.map((step) => ({
      step: step.step,
      description: step.description,
      effort: step.effort as RemediationEffort,
    })) as RemediationStep[] | undefined,
    relatedCves: api.related_cves,
    relatedCwes: api.related_cwes,
    llmProvider: api.llm_provider,
    llmModel: api.llm_model,
    promptTokens: api.prompt_tokens,
    completionTokens: api.completion_tokens,
    createdAt: api.created_at,
    completedAt: api.completed_at,
    errorCode: api.error_code,
    notFiled: api.not_filed,
    severityNeedsPerson: api.severity_needs_person,
    olderInformation: api.older_information,
    answer: api.answer,
    waiting: api.waiting && {
      mine: api.waiting.mine,
      ahead: api.waiting.ahead,
      aboutSeconds: api.waiting.about_seconds,
      reason: api.waiting.wait_reason,
    },
    needsLook: api.needs_look,
    look: api.look,
    givenBy: api.given_by,
    automatic: api.automatic,
    rule: api.rule,
    settings: api.settings,
    lastAnswer: api.last_answer && transformTriageResult(api.last_answer),
  }
}

/**
 * Transform API response for request triage
 */
function transformRequestTriageResponse(api: ApiRequestTriageResponse): RequestTriageResponse {
  return {
    jobId: api.job_id,
    status: api.status as RequestTriageResponse['status'],
    unchanged: Boolean(api.result),
    onHold: api.on_hold,
  }
}

/**
 * Transform API history response
 */
function transformHistoryResponse(api: ApiTriageHistoryResponse): TriageHistoryResponse {
  return {
    data: api.data.map(transformTriageResult),
    total: api.total,
    limit: api.per_page,
    offset: (api.page - 1) * api.per_page,
  }
}

// ============================================
// ENDPOINT BUILDERS
// ============================================

function buildTriageEndpoint(findingId: string): string {
  return `/api/v1/findings/${findingId}/ai-triage`
}

function buildTriageHistoryEndpoint(findingId: string, limit?: number, offset?: number): string {
  // The API pages with page / per_page; an offset is turned into its page.
  const params = new URLSearchParams()
  if (limit) {
    params.set('per_page', limit.toString())
    if (offset) params.set('page', String(Math.floor(offset / limit) + 1))
  }
  const query = params.toString()
  return `/api/v1/findings/${findingId}/ai-triage/history${query ? `?${query}` : ''}`
}

// ============================================
// FETCHERS
// ============================================

/**
 * Where a large AI work stands with a finding, as GET /findings/{id}/ai-check
 * answers it (docs/specs/ai-check-findings.md). The read of the finding's AI
 * triage carries it, also for a finding that was never triaged.
 */
export interface FindingInCheck {
  at_it: boolean
  state?: 'waiting' | 'working' | 'on_hold'
  /** Why it is on hold, as the work names it. */
  reason?: string
  since?: string
  /** Only for who may open the work. */
  check_id?: string
}

interface TriageRead {
  result: AITriageResult | null
  inWork?: FindingInCheck
}

async function fetchTriageResult(url: string): Promise<TriageRead> {
  try {
    const response = await get<(ApiTriageResult | { data: null }) & { in_work?: FindingInCheck }>(
      url
    )
    // Backend returns {data: null} when no triage exists yet
    if (!response || ('data' in response && response.data === null)) {
      return { result: null, inWork: response?.in_work }
    }
    return {
      result: transformTriageResult(response as ApiTriageResult),
      inWork: response.in_work,
    }
  } catch (error: unknown) {
    // 404 fallback for backward compatibility
    if (error && typeof error === 'object' && 'statusCode' in error && error.statusCode === 404) {
      return { result: null }
    }
    throw error
  }
}

async function fetchTriageHistory(url: string): Promise<TriageHistoryResponse> {
  const response = await get<ApiTriageHistoryResponse>(url)
  return transformHistoryResponse(response)
}

async function postTriage(
  url: string,
  { arg }: { arg: RequestTriageInput }
): Promise<RequestTriageResponse> {
  const input: ApiRequestTriageInput = {
    mode: arg.mode,
    again: arg.again,
  }
  const response = await post<ApiRequestTriageResponse>(url, input)
  return transformRequestTriageResponse(response)
}

// ============================================
// HOOKS
// ============================================

/**
 * Whether this person reads what the AI wrote on a finding. Whoever opens the
 * finding does, as they read the comment of a colleague; ai_triage:read adds
 * what was sent and what it cost.
 */
export function useReadsAIAnswers(): boolean {
  const { hasPermission } = usePermissionsSafe()
  // Without the module the API refuses the read: no request then.
  const moduleOn = useModuleEnabled('ai_triage')
  return (
    hasPermission(Permission.AITriageRead) || (moduleOn && hasPermission(Permission.FindingsRead))
  )
}

/**
 * Hook to get the latest triage result for a finding
 *
 * Note: Returns null data (not error) when no triage exists yet (404).
 * This is expected behavior - first triage hasn't been run.
 */
export function useTriageResult(
  findingId: string | null,
  {
    follow,
    refreshInterval,
    ...config
  }: Omit<SWRConfiguration, 'refreshInterval'> & {
    refreshInterval?: number
    /** How long until the next read, from the last answer; 0: no more. */
    follow?: (answer: TriageRead) => number
  } = {}
) {
  const { currentTenant } = useTenant()
  // Not sent for a person who may not read it: no error toast then.
  const canRead = useReadsAIAnswers()
  const key = canRead && currentTenant && findingId ? buildTriageEndpoint(findingId) : null

  const read = useFollow<TriageRead>(key, fetchTriageResult, follow ?? refreshInterval ?? 0, {
    ...defaultConfig,
    // Don't show error toast for 404 (no triage exists yet - expected)
    onError: (error: { statusCode?: number }) => {
      if (error.statusCode !== 404) {
        handleApiError(error, { showToast: true, logError: true })
      }
    },
    ...config,
  })
  return {
    data: read.data?.result,
    inWork: read.data?.inWork,
    error: read.error,
    isLoading: read.isLoading,
    isValidating: read.isValidating,
    mutate: read.mutate,
  }
}

/**
 * Hook to get triage history for a finding
 */
export function useTriageHistory(
  findingId: string | null,
  options?: { limit?: number; offset?: number },
  config?: SWRConfiguration
) {
  const { currentTenant } = useTenant()
  const canRead = useReadsAIAnswers()
  const key =
    canRead && currentTenant && findingId
      ? buildTriageHistoryEndpoint(findingId, options?.limit, options?.offset)
      : null

  return useSWR<TriageHistoryResponse>(key, fetchTriageHistory, {
    ...defaultConfig,
    ...config,
  })
}

/**
 * Hook to trigger AI triage for a finding
 */
export function useRequestTriage(findingId: string | null) {
  const { currentTenant } = useTenant()
  const key = currentTenant && findingId ? buildTriageEndpoint(findingId) : null

  return useSWRMutation<RequestTriageResponse, Error, string | null, RequestTriageInput>(
    key,
    postTriage
  )
}

/**
 * Get cache key for triage result
 */
export function getTriageCacheKey(findingId: string): string {
  return buildTriageEndpoint(findingId)
}

// ============================================
// AI CONFIG HOOK
// ============================================

export { AI_CONFIG_ENDPOINT }

/**
 * Fetch AI config from API
 */
async function fetchAIConfig(url: string): Promise<AIConfig> {
  const response = await get<ApiAIConfigResponse>(url)
  return transformAIConfig(response)
}

/**
 * Hook to get the current AI configuration for the tenant
 *
 * Returns mode, provider, model, and whether AI is enabled
 *
 * @example
 * ```tsx
 * const { data: config, isLoading } = useAIConfig()
 * if (config) {
 *   console.log(`Using ${config.provider} (${config.model})`)
 * }
 * ```
 */
export function useAIConfig(config?: SWRConfiguration, enabled = true) {
  // Inside the app shell the session bootstrap carries the setup and seeds this
  // key (context/bootstrap-session.ts): wait for it, then read the cache.
  const bootstrapPending = useBootstrapPending()
  const { currentTenant } = useTenant()
  const { hasPermission } = usePermissionsSafe()
  const canRead = hasPermission(Permission.AITriageRead)
  const key = enabled && !bootstrapPending && canRead && currentTenant ? AI_CONFIG_ENDPOINT : null

  return useSWR<AIConfig>(key, fetchAIConfig, {
    ...defaultConfig,
    // The session bootstrap seeds this key and the setup changes only by an
    // admin action (which calls mutate): never refetch on mount. A page that
    // shows live usage (settings/ai) passes its own config.
    ...SWR_REFERENCE,
    ...config,
  })
}
