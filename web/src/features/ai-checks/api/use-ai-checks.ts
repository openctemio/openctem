'use client'

/**
 * AI checks of many findings (API docs: server/docs/specs/ai-check-findings.md).
 * Another organization's check, and one the reader may not see, answer 404.
 */
import useSWR from 'swr'

import { usePermissionsSafe } from '@/context/permission-provider'
import { useTenant } from '@/context/tenant-provider'
import { get, patch, post } from '@/lib/api/client'
import { useFollow } from '@/lib/api/use-follow'
import { Permission } from '@/lib/permissions/constants'
import { pollEvery } from '../lib/check-view'
import type {
  AICheck,
  CheckAnswer,
  CheckHours,
  CheckLevel,
  CheckList,
  Decision,
  DecisionPreview,
  DecisionRequest,
  GroupPage,
  GroupView,
  SeriousPage,
  TrialItem,
  TrialSummary,
  UnansweredPage,
  Verdict,
} from '../types'

export const AI_CHECKS_URL = '/api/v1/findings/ai-checks'

/** The path of one check; every part is one path segment, whatever it holds. */
export function aiCheckUrl(id: string, ...rest: string[]): string {
  return [AI_CHECKS_URL, ...[id, ...rest].map(encodeURIComponent)].join('/')
}

/** The URL is the key; a change of organization drops every cached answer. */
function useCheckKey(url: string | null): string | null {
  const { currentTenant } = useTenant()
  const permissions = usePermissionsSafe()
  const mayRead = permissions?.hasPermission(Permission.AITriageRead) ?? false
  return url && currentTenant && mayRead ? url : null
}

const read = <T>(url: string) => get<T>(url)

export function useAIChecks(page: number, perPage: number) {
  return useSWR<CheckList>(
    useCheckKey(`${AI_CHECKS_URL}?page=${page}&per_page=${perPage}`),
    read<CheckList>,
    { refreshInterval: 30_000, keepPreviousData: true }
  )
}

export function useAICheck(id: string | null) {
  return useFollow<AICheck>(useCheckKey(id && aiCheckUrl(id)), read<AICheck>, pollEvery)
}

/** The findings of a check without an answer, for one reason or for all. */
export function useUnanswered(id: string, q: { reason?: string; page: number; perPage: number }) {
  const params = new URLSearchParams({ page: String(q.page), per_page: String(q.perPage) })
  if (q.reason) params.set('reason', q.reason)
  return useSWR<UnansweredPage>(
    useCheckKey(`${aiCheckUrl(id, 'unanswered')}?${params}`),
    read<UnansweredPage>,
    { keepPreviousData: true }
  )
}

/** The trial is blind: an answer is kept only for a finding that has been judged. */
function blind(item: TrialItem): TrialItem {
  return item.judgement ? item : { ...item, answer: undefined }
}

export function useTrial(id: string | null) {
  return useSWR<TrialItem[]>(useCheckKey(id && aiCheckUrl(id, 'trial')), async (url: string) =>
    ((await get<TrialItem[] | null>(url)) ?? []).map(blind)
  )
}

export function useTrialSummary(id: string | null) {
  return useSWR<TrialSummary>(
    useCheckKey(id && aiCheckUrl(id, 'trial', 'summary')),
    read<TrialSummary>
  )
}

export function useCheckGroups(
  id: string,
  { verdict, why, page, perPage }: { verdict: Verdict; why?: string; page: number; perPage: number }
) {
  const query = new URLSearchParams({
    verdict,
    ...(why ? { why } : {}),
    page: String(page),
    per_page: String(perPage),
  })
  return useSWR<GroupPage>(
    useCheckKey(`${aiCheckUrl(id, 'answer-groups')}?${query}`),
    read<GroupPage>,
    {
      keepPreviousData: true,
    }
  )
}

/** What is decided one by one, in all groups of a check; 100 at a time. */
export function readSerious(id: string, page: number) {
  return get<SeriousPage>(`${aiCheckUrl(id, 'one-by-one')}?page=${page}&per_page=100`)
}

/** A group, or one reason of it, or only what has to be decided one by one. */
export function useCheckGroup(
  id: string,
  group: string | null,
  {
    reason = '',
    oneByOne = false,
    page = 1,
  }: { reason?: string; oneByOne?: boolean; page?: number } = {}
) {
  const query = new URLSearchParams({ per_page: '100' })
  if (reason) query.set('reason', reason)
  if (oneByOne) query.set('one_by_one', 'true')
  if (page > 1) query.set('page', String(page))
  return useSWR<GroupView>(
    useCheckKey(group && `${aiCheckUrl(id, 'answer-groups', group)}?${query}`),
    read<GroupView>
  )
}

/**
 * The AI's answer to a finding. Reading it counts as "opened by this person",
 * which a decision needs: ask only for the finding that is on the screen.
 */
export function useCheckAnswer(id: string, findingId: string | null) {
  return useSWR<CheckAnswer>(
    useCheckKey(findingId && aiCheckUrl(id, 'answers', findingId)),
    read<CheckAnswer>,
    { revalidateOnFocus: false }
  )
}

export interface NewCheck {
  finding_ids?: string[]
  filter?: Record<string, string>
  level: CheckLevel
  hours?: CheckHours
  again?: boolean
}

export function createAICheck(body: NewCheck) {
  return post<{ id: string; not_found: number }>(AI_CHECKS_URL, body)
}

export function changeAICheck(
  id: string,
  change: {
    level?: CheckLevel
    hours?: CheckHours
    limit_tokens?: number
    ask_without_proof?: boolean
  }
) {
  return patch<AICheck>(aiCheckUrl(id), change)
}

/** Stores the person's own judgement; the reply holds the AI's answer. It cannot be changed. */
export function judgeTrialItem(id: string, findingId: string, judgement: Verdict) {
  return post<CheckAnswer>(aiCheckUrl(id, 'judgements', findingId), { judgement })
}

/** Asks a few more findings of a kind the trial says too little about. */
export function enlargeTrial(id: string, kind: string) {
  return post<AICheck>(aiCheckUrl(id, 'trial', 'additions'), { kind })
}

export type CheckCommand = 'start' | 'suspend' | 'reactivate' | 'cancel' | 'claim'

/** Each command can be sent twice without harm. */
export function sendCheckCommand(id: string, command: CheckCommand) {
  return post<AICheck>(aiCheckUrl(id, command), {})
}

export function runCheck(id: string, kinds: string[]) {
  return post<AICheck>(aiCheckUrl(id, 'run'), { kinds })
}

export function previewDecision(id: string, group: string, body: DecisionRequest) {
  return post<DecisionPreview>(aiCheckUrl(id, 'answer-groups', group, 'preview'), body)
}

/** Carries out exactly what the preview of the token showed. */
export function applyDecision(id: string, group: string, body: DecisionRequest) {
  return post<Decision>(aiCheckUrl(id, 'answer-groups', group, 'apply'), body)
}
