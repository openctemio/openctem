'use client'

/**
 * The organization's assistant settings (API: GET and PUT
 * /api/v1/organization/settings/ai/assistant; docs:
 * architecture/ai-assistant-settings.md). A change that sends, keeps or allows
 * more needs a recent sign-in (the shared API client asks) and tells every
 * owner and administrator.
 */
import useSWR from 'swr'

import { get, put } from '@/lib/api/client'

export type AssistantCeiling = 'public' | 'internal' | 'restricted'

export interface AssistantSettingsInput {
  enabled: boolean
  /** The most sensitive data class sent to the AI provider. */
  ceiling: AssistantCeiling
  /** Keep the masked text sent with each answer. */
  keep_prompts: boolean
  /** Days a conversation is kept after its last message, 1 to 365. */
  retention_days: number
  /** Questions one person may ask; 0 is unlimited. */
  hourly_limit: number
  daily_limit: number
}

/** The stored settings, and whether restricted data can go to the AI connection in use. */
export interface AssistantSettings extends AssistantSettingsInput {
  /** Restricted can be chosen for this AI connection. */
  restricted_offered?: boolean
  /** Restricted is stored but was not chosen for this AI connection: it is not sent. */
  restricted_ended?: boolean
}

const SETTINGS_URL = '/api/v1/organization/settings/ai/assistant'
export const MAX_LIMIT = 100000
export const MAX_RETENTION_DAYS = 365

export const useAssistantSettings = () =>
  useSWR<AssistantSettings>(SETTINGS_URL, (url: string) => get<AssistantSettings>(url))

export const saveAssistantSettings = (input: AssistantSettingsInput) =>
  put<AssistantSettings>(SETTINGS_URL, input)

const whole = (v: number, min: number, max: number) => Number.isInteger(v) && v >= min && v <= max

export const validSettings = (s: AssistantSettingsInput) =>
  whole(s.retention_days, 1, MAX_RETENTION_DAYS) &&
  whole(s.hourly_limit, 0, MAX_LIMIT) &&
  whole(s.daily_limit, 0, MAX_LIMIT)
