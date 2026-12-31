import type { CheckAnswer } from '@/features/ai-checks/types'
import type { Severity } from '@/features/shared/types'
import type { HealthState } from '@/lib/health-colors'

/**
 * AI Triage status enum
 */
export type TriageStatus = 'pending' | 'processing' | 'completed' | 'failed'

/**
 * Exploitability assessment
 */
export type Exploitability = 'high' | 'medium' | 'low' | 'theoretical'

/**
 * Remediation step effort level
 */
export type RemediationEffort = 'low' | 'medium' | 'high'

/**
 * Remediation step from AI analysis
 */
export interface RemediationStep {
  step: number
  description: string
  effort: RemediationEffort
}

/** One person's look at an answer; it counts for everybody. */
export interface AnswerLook {
  by?: string
  /** Empty when the account is gone. */
  name: string
  at: string
}

/** What a question was asked with. */
export interface AnswerSettings {
  /** Version of the product. */
  product: string
  provider: string
  model: string
  /** The highest class of data that could be sent. */
  ceiling: string
  /** The kinds of value that were masked. */
  masked: string[]
}

/**
 * AI Triage result from the API
 */
export interface AITriageResult {
  id: string
  findingId: string
  status: TriageStatus

  // Analysis results
  severityAssessment?: Severity
  severityJustification?: string
  riskScore?: number
  exploitability?: Exploitability
  exploitabilityDetails?: string
  businessImpact?: string
  priorityRank?: number
  falsePositiveLikelihood?: number
  falsePositiveReason?: string
  summary?: string

  // Recommendations
  remediationSteps?: RemediationStep[]
  relatedCves?: string[]
  relatedCwes?: string[]

  // Metadata
  llmProvider?: string
  llmModel?: string
  promptTokens?: number
  completionTokens?: number

  // Timestamps
  createdAt: string
  completedAt?: string
  /** Failure code of a failed triage; the UI translates it. */
  errorCode?: string
  /** Why no request was filed from the result; the UI translates it. */
  notFiled?: string
  /** Why a proposed lower severity waits for a person; the UI translates it. */
  severityNeedsPerson?: string[]
  /** The AI was asked before it got what the finding's page shows. */
  olderInformation?: boolean
  /** One of three answers with its quotes; absent for older results. */
  answer?: CheckAnswer
  /** Where a run stands that has not ended, as far as the server knows. */
  waiting?: {
    /** The reader waits for it, and can take their request back. */
    mine?: boolean
    /** Runs of the organization that go before it. */
    ahead?: number
    /** Rough seconds until the answer. */
    aboutSeconds?: number
    /** Why it stands still: paused, budget_exhausted, provider_away. */
    reason?: string
  }
  /** The answer differs, and nobody has decided or kept the finding since. */
  needsLook?: boolean
  /** Who kept the finding as it is after this answer. */
  look?: AnswerLook
  /** Whose AI this is: who asked first. No id when the account is gone. */
  givenBy?: { id?: string; name: string }
  /** Nobody asked. */
  automatic?: boolean
  /** The automation that asked, for a reader who may open it. */
  rule?: { id: string; name: string }
  /** What the question was asked with; absent without ai_triage:read and for older answers. */
  settings?: AnswerSettings
  /** The last completed analysis while this one, the latest, is not completed. */
  lastAnswer?: AITriageResult
}

/**
 * An AI triage job is a machine's work, so its status is a health state
 * (research/247 section 4): pending queued, analyzing running, completed ok,
 * failed down. The map holds no classes.
 */
export const TRIAGE_STATUS_CONFIG: Record<TriageStatus, { label: string; health: HealthState }> = {
  pending: { label: 'Pending', health: 'queued' },
  processing: { label: 'Analyzing', health: 'run' },
  completed: { label: 'Completed', health: 'ok' },
  failed: { label: 'Failed', health: 'down' },
}

/** Exploitability as an ordinal level (bars and the word), not a colour. */
export const EXPLOITABILITY_CONFIG: Record<
  Exploitability,
  { label: string; level: 0 | 1 | 2 | 3 }
> = {
  high: { label: 'High', level: 3 },
  medium: { label: 'Medium', level: 2 },
  low: { label: 'Low', level: 1 },
  theoretical: { label: 'Theoretical', level: 0 },
}

/** Remediation effort as an ordinal level. */
export const EFFORT_CONFIG: Record<RemediationEffort, { label: string; level: 0 | 1 | 2 | 3 }> = {
  low: { label: 'Low Effort', level: 1 },
  medium: { label: 'Medium Effort', level: 2 },
  high: { label: 'High Effort', level: 3 },
}

/**
 * Request body for triggering AI triage
 */
export interface RequestTriageInput {
  mode?: 'quick' | 'detailed'
  /** Ask the model even when nothing changed since the last analysis. */
  again?: boolean
}

/**
 * Response from triggering AI triage
 */
export interface RequestTriageResponse {
  jobId: string
  /** 'with_ai': a large AI work has the finding; nothing was asked. */
  status: TriageStatus | 'with_ai'
  /** With 'with_ai': that work stands still. */
  onHold?: boolean
  /** Nothing changed since the last analysis: its result answers the request. */
  unchanged: boolean
}

/**
 * Paginated triage history response
 */
export interface TriageHistoryResponse {
  data: AITriageResult[]
  total: number
  limit: number
  offset: number
}

/**
 * AI mode for the tenant
 */
export type AIMode = 'platform' | 'byok' | 'agent' | 'disabled'

/**
 * AI configuration info returned from the API
 */
/** Why AI triage cannot run for the organization (GET /findings/ai-triage/config). */
export type AIUnavailableReason =
  | 'not_enabled'
  | 'platform_not_configured'
  | 'own_provider_not_allowed'
  | 'own_provider_not_configured'
  | 'budget_exhausted'
  | 'own_limit_reached'

export interface AIConfig {
  mode: AIMode
  provider: string
  model: string
  isEnabled: boolean
  reason?: AIUnavailableReason
  /** The platform has an AI provider, also said while AI triage is off. */
  platformConfigured?: boolean
  autoTriageEnabled: boolean
  autoTriageSeverities?: string[]
  /** The monthly tokens at which calls stop for whoever pays; 0: none. */
  monthlyTokenLimit: number
  tokensUsedThisMonth: number
  /** Who pays for the calls: the organization with its own key, or the platform. */
  tokenPayer?: 'platform' | 'organization'
  /** How far the caller may use AI: only people on the organization's list can. */
  yourRole?: 'use' | 'work' | 'none'
}

/**
 * Provider display names
 */
export const PROVIDER_DISPLAY_NAMES: Record<string, string> = {
  claude: 'Claude',
  openai: 'OpenAI',
  gemini: 'Gemini',
  agent: 'Self-hosted',
}

/**
 * Mode display names
 */
export const MODE_DISPLAY_NAMES: Record<AIMode, string> = {
  platform: 'Platform AI',
  byok: 'Your API Key',
  agent: 'Self-hosted',
  disabled: 'Disabled',
}
