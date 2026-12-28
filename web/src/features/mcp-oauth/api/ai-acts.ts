/**
 * When AI has to ask, chosen once for the organization
 * (server/docs/specs/ai-acts.md).
 */

'use client'

import useSWR from 'swr'

import { useTenant } from '@/context/tenant-provider'
import { get, put } from '@/lib/api/client'
import { mutate as globalMutate } from '@/lib/swr-mutate'

export type ActMode = 'normal' | 'ask_all' | 'read_only'
export type ActWay = 'run' | 'ask' | 'never'

export interface ActGroup {
  group: string
  reads: boolean
  /** What the organization chose for this kind alone; absent: it follows the mode. */
  set?: ActWay
  /** What counts under each mode while `set` is absent. */
  by_mode: Record<ActMode, ActWay>
  allowed: ActWay[]
}

export interface AIActs {
  mode: ActMode
  groups: ActGroup[]
}

export interface AIActsUpdate {
  mode: ActMode
  groups: Record<string, ActWay>
}

export const AI_ACTS_URL = '/api/v1/mcp-access/acts'

export function useAIActs() {
  const { currentTenant } = useTenant()
  return useSWR<AIActs>(currentTenant ? AI_ACTS_URL : null, (url: string) => get<AIActs>(url))
}

export async function updateAIActs(u: AIActsUpdate): Promise<AIActs> {
  const saved = await put<AIActs>(AI_ACTS_URL, u)
  await globalMutate(AI_ACTS_URL, saved, { revalidate: false })
  return saved
}
