'use client'

/**
 * The organization's AI masking policy and its preview (API docs:
 * architecture/ai-context-masking.md). Owners and administrators; a change
 * needs a recent sign-in (the shared API client asks) and is audited.
 *
 * Wire types are written here while the API change lands separately. The
 * read answers null when the route is not there yet (404) or the caller may
 * not read it (403): the section then renders nothing.
 *
 * Secrets are always masked and restricted data is always masked in full;
 * neither is configurable, so the API does not list them.
 */
import useSWR from 'swr'

import { del, get, post, put } from '@/lib/api/client'
import { ApiClientError } from '@/lib/api/error-handler'

/** The classes an administrator may leave readable in internal data. */
export type AIMaskingClass =
  'hosts' | 'ips' | 'emails' | 'users' | 'url_params' | 'orgs' | 'tickets'

export interface AIMaskingClassState {
  class: AIMaskingClass | string
  masked: boolean
}

export interface AIMaskingPolicy {
  classes: AIMaskingClassState[]
  mask_subdomain_labels: boolean
  terms: string[]
  max_terms: number
  updated_at?: string
  updated_by?: string
  /** Where the organization's AI requests go now (absent on an older server). */
  connection?: AIMaskingConnection
}

/** The AI connection in use and what it gets beyond masked data. */
export interface AIMaskingConnection {
  /** platform, own, or empty while AI is off */
  id: string
  provider?: string
  base_url?: string
  /** The model at an own address; real data is allowed for this one. */
  model?: string
  /** Changes with every change of the AI settings; turning real data on sends it. */
  version?: string
  /** Real data can be allowed: the organization's own model, or the platform's internal one. */
  may_have_real_data: boolean
  real_data: boolean
  real_secrets: boolean
  updated_at?: string
  /** Who runs the platform's internal model; its address is not shown. */
  run_by?: string
  /** The platform's mark, named when real data is turned on. */
  mark?: string
  /** Real data was on for the platform's model and ended then. */
  ended_at?: string
  /** What scanners recorded can be sent to this connection (absent on an older server). */
  may_have_evidence?: boolean
  /** It is sent, without login data. */
  evidence?: boolean
  evidence_updated_at?: string
  evidence_updated_by?: string
}

/** Replaces the policy: `off` lists the classes left readable. */
export interface AIMaskingUpdate {
  off: string[]
  mask_subdomain_labels: boolean
  terms: string[]
}

export type AIPreviewDataClass = 'public' | 'internal' | 'restricted'

export interface AIMaskingPlaceholder {
  token: string
  class: string
}

/** Exactly what the model would get; placeholders carry their class, never their value. */
export interface AIMaskingPreview {
  text: string
  placeholders: AIMaskingPlaceholder[]
  fields_sent: string[]
  fields_withheld: string[]
  data_class: string
}

export const AI_MASKING_URL = '/api/v1/organization/settings/ai/masking'
export const AI_ERR_POLICY_RESTRICTED = 'AI_POLICY_RESTRICTED'
export const AI_ERR_NOTHING_TO_SEND = 'AI_NOTHING_TO_SEND'
export const AI_ERR_CONNECTION_CHANGED = 'AI_CONNECTION_CHANGED'

/** Term length bounds the API enforces. */
export const AI_TERM_MIN = 3
export const AI_TERM_MAX = 128

export function useAIMasking(enabled: boolean) {
  return useSWR<AIMaskingPolicy | null>(
    enabled ? AI_MASKING_URL : null,
    async (url: string) => {
      try {
        return await get<AIMaskingPolicy>(url)
      } catch (err) {
        if (err instanceof ApiClientError && (err.statusCode === 404 || err.statusCode === 403)) {
          return null
        }
        throw err
      }
    },
    { revalidateOnFocus: false, shouldRetryOnError: false }
  )
}

export async function updateAIMasking(body: AIMaskingUpdate): Promise<AIMaskingPolicy> {
  return put<AIMaskingPolicy>(AI_MASKING_URL, body)
}

export async function previewAIMasking(
  findingId: string,
  dataClass: AIPreviewDataClass
): Promise<AIMaskingPreview> {
  return post<AIMaskingPreview>(`${AI_MASKING_URL}/preview`, {
    finding_id: findingId,
    data_class: dataClass,
  })
}

export type AIRealChoice = 'data' | 'secrets'

const realDataUrl = (choice: AIRealChoice) =>
  `${AI_MASKING_URL}/real-data${choice === 'secrets' ? '/secrets' : ''}`

/** Names the connection the person confirmed; the API refuses it when it changed. */
export const allowRealData = (choice: AIRealChoice, c: AIMaskingConnection) =>
  post<AIMaskingPolicy>(realDataUrl(choice), {
    provider: c.provider,
    base_url: c.base_url,
    model: c.model,
    mark: c.mark,
    version: c.version,
    under_our_control: true,
  })

export const stopRealData = (choice: AIRealChoice) => del<AIMaskingPolicy>(realDataUrl(choice))

const EVIDENCE_URL = `${AI_MASKING_URL}/evidence`

/** Lets the connection shown get what scanners recorded; the API refuses it when it changed. */
export const allowEvidence = (c: AIMaskingConnection) =>
  post<AIMaskingPolicy>(EVIDENCE_URL, {
    connection: c.id,
    provider: c.provider,
    base_url: c.base_url,
    mark: c.mark,
    version: c.version,
  })

export const stopEvidence = () => del<AIMaskingPolicy>(EVIDENCE_URL)
