'use client'

/**
 * Whether the organization's AI work is paused (API: GET/PUT
 * /api/v1/organization/settings/ai/queue). Whoever may lower the AI limits
 * pauses it, without a code; only an owner or administrator continues it.
 */
import useSWR from 'swr'

import { get, put } from '@/lib/api/client'

export interface AIQueue {
  paused: boolean
  paused_at?: string
  /** The caller can continue the work. */
  may_continue: boolean
  /** Who can, at most three names, for a caller who cannot. */
  ask?: string[]
}

export const AI_QUEUE_URL = '/api/v1/organization/settings/ai/queue'

export function useAIQueue(enabled: boolean) {
  return useSWR<AIQueue>(enabled ? AI_QUEUE_URL : null, (url: string) => get<AIQueue>(url))
}

export const pauseAI = (paused: boolean) => put<AIQueue>(AI_QUEUE_URL, { paused })
