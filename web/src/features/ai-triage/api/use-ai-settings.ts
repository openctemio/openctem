'use client'

/**
 * The organization's AI settings (API: GET/PUT
 * /api/v1/organization/settings/ai and POST .../test, owners and
 * administrators; a change needs a recent sign-in and is audited). Nothing is
 * sent to an AI provider until AI triage is on. The provider key is
 * write-only: the API returns only whether it is set, its last four
 * characters and when and by whom it was set.
 */
import useSWR from 'swr'

import { AI_TEST_TIMEOUT, type AIAuthority, type AITestFindings } from '@/lib/ai-connection'
import { get, post, put } from '@/lib/api/client'

export type AISource = 'platform' | 'own' | 'off'
export type AIProviderKind =
  | 'claude'
  | 'openai'
  | 'gemini'
  | 'openai_compatible'
  | 'anthropic_compatible'
  | 'openai_responses'
  | 'gemini_compatible'

export interface AIKeyInfo {
  set: boolean
  last4?: string
  updated_at?: string
  /** The user who set it. */
  updated_by?: string
}

export interface AISettings {
  enabled: boolean
  /** When an administrator turned it on. */
  enabled_at?: string
  /** Who turned it on: a user id, or "upgrade" (used before consent existed). */
  enabled_by?: string
  source: AISource
  provider: AIProviderKind | ''
  base_url: string
  model: string
  /** Requests the own provider gets at the same time; 0: not chosen. */
  max_parallel?: number
  /** Where the key goes at an own address: '' (usual), bearer, none or a header name. */
  sign_in?: string
  /** Names of the extra headers; the values are never sent back. */
  header_names?: string[]
  /** Requests a minute from each API server; 0: not chosen. */
  calls_per_minute?: number
  /** How long an answer may take; 0: the default. */
  answer_seconds?: number
  /** Monthly tokens at which calls with the own key stop; 0: none. */
  own_monthly_tokens?: number
  /** Certificate authorities (PEM) trusted for this connection only, and how to show them. */
  ca_pem?: string
  authorities?: AIAuthority[]
  key: AIKeyInfo
  /** The platform policy: organizations may use their own provider. */
  own_provider_allowed: boolean
  providers: AIProviderKind[]
  updated_at?: string
  updated_by?: string
  /** What this save turned off: the connection is another one now. */
  permissions_ended?: string[]
}

/** A partial change: omitted fields keep their value. api_key: omit to keep, "" to remove. */
export interface AISettingsPatch {
  enabled?: boolean
  source?: AISource
  provider?: AIProviderKind | ''
  base_url?: string
  model?: string
  /** 0: the default of the provider. */
  max_parallel?: number
  sign_in?: string
  calls_per_minute?: number
  answer_seconds?: number
  /** 0: no stopping point. */
  own_monthly_tokens?: number
  ca_pem?: string
  /** Replaces every extra header; {} removes them, left out they stay. */
  headers?: Record<string, string>
  api_key?: string
}

export type AITestCode =
  | 'ok'
  | 'invalid_url'
  | 'blocked_address'
  | 'key_required'
  | 'not_configured'
  | 'auth_failed'
  | 'rate_limited'
  | 'timeout'
  | 'provider_error'
  | 'model_not_available'
  | 'access_denied'
  | 'quota_exceeded'
  | 'wrong_address'
  | 'not_an_ai_answer'
  | 'certificate'
  | 'request_not_supported'
  | 'not_working'
  | 'model_loading'
  | 'choose_model'
  | 'missing_v1'
  | 'invalid_answer'

export interface AITestResult extends AITestFindings {
  ok: boolean
  code: AITestCode
}

export const AI_SETTINGS_URL = '/api/v1/organization/settings/ai'

export function useAISettings(enabled: boolean) {
  return useSWR<AISettings>(enabled ? AI_SETTINGS_URL : null, (url: string) => get<AISettings>(url))
}

export async function updateAISettings(patch: AISettingsPatch): Promise<AISettings> {
  return put<AISettings>(AI_SETTINGS_URL, patch)
}

/**
 * Calls the provider from the server, without finding data. `models_only` reads
 * the names of its models and asks no model a question.
 */
export async function testAIProvider(
  values: AISettingsPatch & { models_only?: boolean }
): Promise<AITestResult> {
  return post<AITestResult>(`${AI_SETTINGS_URL}/test`, values, { timeout: AI_TEST_TIMEOUT })
}
