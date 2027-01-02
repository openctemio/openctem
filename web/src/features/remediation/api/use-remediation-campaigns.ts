'use client'

/**
 * Remediation campaigns: programs of remediation tasks under one owner and
 * one due date (server/docs/rfcs/RFC-098-remediation-tasks.md). A campaign holds
 * tasks, never findings; its numbers come from its tasks, counted on the
 * server within the caller's data scope.
 */

import useSWR, { useSWRConfig } from 'swr'
import useSWRMutation from 'swr/mutation'
import { useCallback, useMemo } from 'react'
import { get, post, patch, del } from '@/lib/api/client'

export type CampaignStatus = 'draft' | 'active' | 'completed' | 'canceled'
export type CampaignPriority = 'critical' | 'high' | 'medium' | 'low'

export const CAMPAIGN_STATUSES: readonly CampaignStatus[] = [
  'draft',
  'active',
  'completed',
  'canceled',
]

/** Campaign priorities, highest first (pkg/domain/remediation CampaignPriority). */
export const CAMPAIGN_PRIORITIES: readonly CampaignPriority[] = [
  'critical',
  'high',
  'medium',
  'low',
]

export interface CampaignSummary {
  /** Tasks of the campaign the caller can see. */
  tasks: number
  /** Open, in progress, verifying or on hold. */
  live_tasks: number
  done_tasks: number
  /** Live and past their deadline. */
  overdue_tasks: number
  /** Tasks outside the caller's data scope (count only). */
  hidden_tasks: number
  /** Visible archived tasks, left out of every other figure: tasks +
   * archived_tasks is the total of the campaign's task list. */
  archived_tasks: number
  /** Primary findings of the visible tasks. */
  findings: number
  closed_findings: number
  verified_findings: number
  /** 0..100 = closed_findings / findings. */
  progress: number
}

export interface CampaignTicketLink {
  provider: string
  issue_key: string
  issue_url: string
}

export interface RemediationCampaign {
  id: string
  name: string
  description: string
  status: CampaignStatus
  priority: CampaignPriority
  assigned_to?: string
  assigned_team?: string
  /** Display names, never addresses; absent for a person who left. */
  assigned_to_name?: string
  assigned_team_name?: string
  created_by?: string
  start_date?: string
  due_date?: string
  completed_at?: string
  tags: string[]
  created_at: string
  updated_at: string
  /** Changes on every save; sent back on edits so a stale save answers 409. */
  version: number
  is_overdue: boolean
  /** The caller may change it (a restricted caller: every task is fully in scope). */
  can_edit: boolean
  summary: CampaignSummary
  ticket?: CampaignTicketLink | null
}

export interface CampaignPage {
  data: RemediationCampaign[]
  total: number
  page: number
  per_page: number
  total_pages?: number
  /** Campaigns the caller may see per status, with the same priority and search. */
  status_counts?: Record<CampaignStatus, number>
}

export const CAMPAIGNS = '/api/v1/remediation/campaigns'

export interface CampaignListFilters {
  status?: CampaignStatus
  priority?: CampaignPriority
  search?: string
  page?: number
  perPage?: number
}

export function campaignListUrl(f: CampaignListFilters): string {
  const p = new URLSearchParams()
  if (f.status) p.set('status', f.status)
  if (f.priority) p.set('priority', f.priority)
  if (f.search?.trim()) p.set('search', f.search.trim())
  p.set('page', String(f.page ?? 1))
  p.set('per_page', String(f.perPage ?? 25))
  return `${CAMPAIGNS}?${p.toString()}`
}

export function useRemediationCampaigns(f: CampaignListFilters, enabled = true) {
  return useSWR<CampaignPage>(enabled ? campaignListUrl(f) : null, get, {
    keepPreviousData: true,
  })
}

/**
 * Totals per status for the filter chips, from the list response's own
 * status_counts (same search and priority, whatever status is selected), so
 * the chips cost no request of their own and never count one page in the
 * browser.
 */
export function useCampaignStatusCounts(page: CampaignPage | undefined) {
  return useMemo(() => {
    if (!page) return undefined
    const out = { all: 0 } as Record<CampaignStatus | 'all', number>
    for (const s of CAMPAIGN_STATUSES) {
      out[s] = page.status_counts?.[s] ?? 0
      out.all += out[s]
    }
    return out
  }, [page])
}

export function useRemediationCampaign(id: string | undefined) {
  return useSWR<RemediationCampaign>(id ? `${CAMPAIGNS}/${id}` : null, get)
}

/** Revalidates every cached campaign list and record. */
export function useRevalidateCampaigns() {
  const { mutate } = useSWRConfig()
  return useCallback(
    () => mutate((key) => typeof key === 'string' && key.startsWith(CAMPAIGNS)),
    [mutate]
  )
}

export interface CampaignFields {
  name?: string
  description?: string
  priority?: CampaignPriority
  assigned_to?: string | null
  assigned_team?: string | null
  start_date?: string | null
  due_date?: string | null
  tags?: string[]
}

export const campaignApi = {
  create: (body: CampaignFields & { name: string; task_ids?: string[]; move?: boolean }) =>
    post<RemediationCampaign>(`${CAMPAIGNS}/`, body),
  update: (id: string, body: CampaignFields & { version: number }) =>
    patch<RemediationCampaign>(`${CAMPAIGNS}/${id}`, body),
  setStatus: (id: string, body: { status: 'active' | 'completed' | 'canceled'; version: number }) =>
    patch<RemediationCampaign>(`${CAMPAIGNS}/${id}/status`, body),
  addTasks: (id: string, body: { task_ids: string[]; move?: boolean }) =>
    post<RemediationCampaign>(`${CAMPAIGNS}/${id}/tasks`, body),
  removeTask: (id: string, taskId: string) =>
    del<RemediationCampaign>(`${CAMPAIGNS}/${id}/tasks/${taskId}`),
  remove: (id: string) => del<void>(`${CAMPAIGNS}/${id}`),
}

export interface CampaignTicketInfo {
  campaign_id: string
  provider: string
  issue_key: string
  issue_url: string
  already_existed: boolean
}

/** A task the request named that is in another campaign (409 TASKS_IN_OTHER_CAMPAIGN). */
export interface TaskInOtherCampaign {
  task_id: string
  campaign_id: string
  campaign_name: string | null
  can_move: boolean
}

/**
 * Creates (or returns the existing) Jira epic for a campaign. Idempotent on the
 * backend: invoking it again returns the existing link with already_existed=true.
 */
export function useCreateCampaignTicket(id: string) {
  return useSWRMutation<CampaignTicketInfo, Error, string, { project_key: string }>(
    `${CAMPAIGNS}/${id}/create-ticket`,
    (url: string, { arg }: { arg: { project_key: string } }) => post(url, arg)
  )
}
