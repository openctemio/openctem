'use client'

/** What a person asked the AI (API docs: server/docs/specs/ai-question-results.md). */

import { usePermissionsSafe } from '@/context/permission-provider'
import { useTenant } from '@/context/tenant-provider'
import { get } from '@/lib/api/client'
import { useFollow } from '@/lib/api/use-follow'
import { Permission } from '@/lib/permissions/constants'
import type { Verdict } from '../types'

export const AI_QUESTIONS_URL = '/api/v1/findings/ai-triage/requests'

export type QuestionGroup = 'needs_look' | 'working' | 'finished'

export interface AIQuestion {
  kind: string
  /** The run that answers or has answered. */
  id: string
  state: string
  needs_look: boolean
  findings: number
  finding?: { id: string; title: string; severity: string; location?: string }
  verdict?: Verdict
  /** The first reason, written by the AI: untrusted text. */
  reason?: string
  suggested_severity?: string
  asked_at: string
  ended_at?: string
  error_code?: string
  wait_reason?: string
  ahead?: number
  about_seconds?: number
  look?: { by?: string; name: string; at: string }
  given_by?: { id: string; name: string }
}

export interface AIQuestionList {
  data: AIQuestion[]
  counts: Record<QuestionGroup, number>
  total: number
  page: number
  per_page: number
}

/** Often while something is on its way; else now and then, for a question asked later. */
function pollEvery(latest: AIQuestionList): number {
  return latest.counts.working > 0 ? 30_000 : 60_000
}

export function useAIQuestions(q: {
  group: QuestionGroup
  search: string
  page: number
  perPage: number
}) {
  const { currentTenant } = useTenant()
  const { hasPermission } = usePermissionsSafe()
  const mayRead = hasPermission(Permission.FindingsRead)
  const params = new URLSearchParams({
    group: q.group,
    page: String(q.page),
    per_page: String(q.perPage),
  })
  if (q.search) params.set('search', q.search)
  return useFollow<AIQuestionList>(
    currentTenant && mayRead ? `${AI_QUESTIONS_URL}?${params}` : null,
    (url: string) => get<AIQuestionList>(url),
    pollEvery,
    { keepPreviousData: true }
  )
}
