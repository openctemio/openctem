'use client'

/**
 * AI checks of many findings (API docs: server/docs/specs/ai-check-findings.md).
 * Another organization's check, and one the reader may not see, answer 404.
 */
import useSWR from 'swr'

import { usePermissionsSafe } from '@/context/permission-provider'
import { useTenant } from '@/context/tenant-provider'
import { get, post } from '@/lib/api/client'
import { Permission } from '@/lib/permissions/constants'
import { pollEvery } from '../lib/check-view'
import type { AICheck, Judgement, TrialItem, TrialSummary } from '../types'

export const AI_CHECKS_URL = '/api/v1/findings/ai-checks'

/** The path of one check; every part is one path segment, whatever it holds. */
export function aiCheckUrl(id: string, ...rest: string[]): string {
  return [AI_CHECKS_URL, ...[id, ...rest].map(encodeURIComponent)].join('/')
}

function useCheckKey(url: string | null): [string, string] | null {
  const { currentTenant } = useTenant()
  const permissions = usePermissionsSafe()
  const mayRead = permissions?.hasPermission(Permission.AITriageRead) ?? false
  return url && currentTenant && mayRead ? [url, currentTenant.id] : null
}

export function useAICheck(id: string | null) {
  return useSWR<AICheck>(
    useCheckKey(id && aiCheckUrl(id)),
    ([url]: [string]) => get<AICheck>(url),
    {
      refreshInterval: (latest) => pollEvery(latest),
    }
  )
}

/** The trial is blind: an answer is kept only for a finding that has been judged. */
function blind(item: TrialItem): TrialItem {
  return item.judged ? item : { ...item, answer: null }
}

export function useTrial(id: string | null) {
  return useSWR<{ items: TrialItem[] }>(
    useCheckKey(id && aiCheckUrl(id, 'trial')),
    async ([url]: [string]) => {
      const page = await get<{ items: TrialItem[] | null }>(url)
      return { items: (page.items ?? []).map(blind) }
    }
  )
}

export function useTrialSummary(id: string | null) {
  return useSWR<TrialSummary>(
    useCheckKey(id && aiCheckUrl(id, 'trial', 'summary')),
    ([url]: [string]) => get<TrialSummary>(url)
  )
}

/** Stores the person's own judgement; the reply holds the AI's answer. It cannot be changed. */
export function judgeTrialItem(id: string, findingId: string, judgement: Judgement) {
  return post<TrialItem>(aiCheckUrl(id, 'trial', findingId), { judgement })
}

export type CheckCommand = 'start' | 'pause' | 'continue' | 'stop' | 'takeover'

/** Each command can be sent twice without harm. */
export function sendCheckCommand(id: string, command: CheckCommand) {
  return post<AICheck>(aiCheckUrl(id, command), {})
}

export function runCheck(id: string, kinds: string[]) {
  return post<AICheck>(aiCheckUrl(id, 'run'), { kinds })
}
