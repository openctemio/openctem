/**
 * API types for AI Triage endpoints (snake_case matching backend)
 */

import type { CheckAnswer } from '@/features/ai-checks/types'
import type { AnswerLook, AnswerSettings } from '../types'

/**
 * API response for triage result
 */
export interface ApiTriageResult {
  id: string
  status: string
  severity_assessment?: string
  severity_justification?: string
  risk_score?: number
  exploitability?: string
  exploitability_details?: string
  business_impact?: string
  priority_rank?: number
  false_positive_likelihood?: number
  false_positive_reason?: string
  summary?: string
  remediation_steps?: ApiRemediationStep[]
  related_cves?: string[]
  related_cwes?: string[]
  llm_provider?: string
  llm_model?: string
  prompt_tokens?: number
  completion_tokens?: number
  created_at: string
  completed_at?: string
  /** Failure code of a failed triage (never raw error text). */
  error_code?: string
  /** Why no request was filed from the result. */
  not_filed?: string
  /** Why a proposed lower severity waits for a person. */
  severity_needs_person?: string[]
  /** The AI was asked before it got what the finding's page shows. */
  older_information?: boolean
  /** One of three answers with its quotes; absent for older results. */
  answer?: CheckAnswer
  /** Where a run stands that has not ended; the time is in seconds. */
  waiting?: { mine?: boolean; ahead?: number; about_seconds?: number; wait_reason?: string }
  needs_look?: boolean
  look?: AnswerLook
  given_by?: { id?: string; name: string }
  automatic?: boolean
  rule?: { id: string; name: string }
  settings?: AnswerSettings
  /** The last completed result while this one, the latest, is not completed. */
  last_answer?: ApiTriageResult
}

/**
 * API remediation step
 */
export interface ApiRemediationStep {
  step: number
  description: string
  effort: string
}

/**
 * API response for triggering triage
 */
export interface ApiRequestTriageResponse {
  on_hold?: boolean
  job_id: string
  status: string
  /** The last result, when nothing changed since it; no new analysis started. */
  result?: ApiTriageResult
}

/**
 * API response for triage history
 */
export interface ApiTriageHistoryResponse {
  data: ApiTriageResult[]
  total: number
  page: number
  per_page: number
}

/**
 * API request body for triggering triage
 */
export interface ApiRequestTriageInput {
  mode?: 'quick' | 'detailed'
  again?: boolean
}

/**
 * API response for AI config
 */
export interface ApiAIConfigResponse {
  mode: string
  provider: string
  model: string
  is_enabled: boolean
  /** Why is_enabled is false: not_enabled, platform_not_configured, own_provider_not_allowed, own_provider_not_configured, budget_exhausted. */
  reason?: string
  /** The platform has an AI provider, also said while AI triage is off. */
  platform_configured?: boolean
  auto_triage_enabled: boolean
  auto_triage_severities?: string[]
  monthly_token_limit: number
  tokens_used_this_month: number
  token_payer?: 'platform' | 'organization'
  your_role?: 'use' | 'work' | 'none'
}
