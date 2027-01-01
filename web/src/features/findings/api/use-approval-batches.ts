/**
 * Group exceptions: one approval decision covering the open findings of a
 * remediation task (server/docs/rfcs/RFC-111-approval-policy.md). The task asks
 * for it (preview, then request); the approvals inbox decides it once.
 */

'use client'

import useSWR from 'swr'
import { get, post } from '@/lib/api/client'
import { useTenant } from '@/context/tenant-provider'
import type { ApprovalStatus } from '../types/finding.types'
import type { ApprovalEvaluation, ApprovalTier, RiskClass } from '../lib/approval-policy'

export type GroupExceptionStatus = 'accepted' | 'false_positive'

/** Why the preview left a finding out of the group. */
export type GroupExceptionSkip = 'not_found' | 'cannot_move' | 'pending_request' | 'still_new'

/** One open finding of the task in the preview. */
export interface GroupExceptionPreviewMember {
  finding_id: string
  title?: string
  severity?: string
  tier?: ApprovalTier
  risk_class?: RiskClass
  /** The member's own end (accepted): the requested end or its cap. */
  end?: string
  /** The requested end was past this member's cap, so it ends earlier. */
  shortened?: boolean
  skipped?: GroupExceptionSkip
}

/** POST .../exception/preview: how the group would be decided now. */
export interface GroupExceptionPreview {
  /** The group's evaluation: the highest member tier, never below peer. */
  evaluation: ApprovalEvaluation
  members: GroupExceptionPreviewMember[]
  included: number
  skipped: number
  /**
   * The organization's levels let the caller decide every member alone:
   * requesting applies the exception at once (tier single).
   */
  decided_alone?: boolean
}

/** Body of the preview and of the request. */
export interface GroupExceptionInput {
  /**
   * The task version the caller read: required on the request (409 when the
   * task changed since), optional on the preview.
   */
  version?: number
  requested_status: GroupExceptionStatus
  closure_reason: string
  justification: string
  /** RFC 3339; accepted only. */
  expires_at?: string
  /**
   * Confirms a group above the bulk ceiling (the API answers 400
   * BULK_TOO_LARGE until it is sent).
   */
  approved?: boolean
}

/** A member request of a group exception. */
export interface ApprovalBatchMember {
  approval_id: string
  finding_id: string
  title?: string
  severity?: string
  status: ApprovalStatus
  expires_at?: string
}

/** A group exception. */
export interface ApprovalBatch {
  id: string
  source_type: string
  source_id: string
  source_title?: string
  requested_status: GroupExceptionStatus
  closure_reason: string
  justification: string
  expires_at?: string
  requested_by?: string
  /** The requester's name while they are a current member (else "Former member"). */
  requested_by_name?: string
  tier: ApprovalTier
  risk_class: RiskClass
  approvals_required: number
  approvals_collected: number
  status: ApprovalStatus
  decide_by: string
  member_count: number
  /**
   * Members still waiting for the decision: a member left out or canceled is
   * not counted. member_count keeps every member the group started with.
   */
  pending_count?: number
  /**
   * The members by their own outcome: a decided group says what it did
   * (1 approved, 2 left out), not how many it was asked for. left_out_count
   * is every member of a rejected group; skipped_count changed meanwhile.
   */
  approved_count?: number
  left_out_count?: number
  skipped_count?: number
  decided_by?: string
  decided_at?: string
  rejection_reason?: string
  created_at: string
  /** Only on the detail read. */
  members?: ApprovalBatchMember[]
  /** Only on the approval that applied the group. */
  applied?: number
  /** Members canceled because their finding moved meanwhile. */
  canceled?: string[]
  /** Members whose end was cut to their cap at decision time. */
  shortened?: number
  /**
   * The caller asked for this pending group and is the organization's only
   * active person and its owner: they may approve it themselves.
   */
  self_approval_available?: boolean
}

export interface ApprovalBatchList {
  data: ApprovalBatch[]
  total: number
  page: number
  per_page: number
}

const BATCHES = '/api/v1/approvals/batches'

function taskExceptionUrl(taskId: string): string {
  return `/api/v1/remediation/tasks/${encodeURIComponent(taskId)}/exception`
}

export function approvalBatchesUrl(
  page: number,
  perPage: number,
  status?: ApprovalStatus,
  sourceId?: string
): string {
  const p = new URLSearchParams({ page: String(page), per_page: String(perPage) })
  if (status) p.set('status', status)
  if (sourceId) p.set('source_id', sourceId)
  return `${BATCHES}?${p.toString()}`
}

/** One page of the group exceptions the caller may see (every member in scope). */
export function useApprovalBatches(
  page: number,
  perPage: number,
  status?: ApprovalStatus,
  enabled = true,
  sourceId?: string
) {
  const { currentTenant } = useTenant()
  return useSWR<ApprovalBatchList>(
    currentTenant && enabled ? approvalBatchesUrl(page, perPage, status, sourceId) : null,
    get,
    { revalidateOnFocus: false, keepPreviousData: true }
  )
}

/** One group exception with its member requests. */
export function useApprovalBatch(id: string | null | undefined) {
  const { currentTenant } = useTenant()
  return useSWR<ApprovalBatch>(
    currentTenant && id ? `${BATCHES}/${encodeURIComponent(id)}` : null,
    get,
    { revalidateOnFocus: false }
  )
}

/**
 * The pending group exception of one task, if the caller can see it. The
 * server filters by the task (a task has at most one pending exception; the
 * request answers 409 when one exists).
 */
export function usePendingTaskException(taskId: string | undefined, enabled = true) {
  const { data, mutate, isLoading } = useApprovalBatches(
    1,
    1,
    'pending',
    !!taskId && enabled,
    taskId
  )
  const batch = data?.data.find((b) => b.source_id === taskId)
  return { batch, mutate, isLoading }
}

export const approvalBatchApi = {
  /** One group with its members and whether the caller may approve it alone. */
  get: (id: string) => get<ApprovalBatch>(`${BATCHES}/${encodeURIComponent(id)}`),
  preview: (taskId: string, body: GroupExceptionInput) =>
    post<GroupExceptionPreview>(`${taskExceptionUrl(taskId)}/preview`, body),
  request: (taskId: string, body: GroupExceptionInput) =>
    post<ApprovalBatch>(taskExceptionUrl(taskId), body),
  /** 200 with status "pending" while more sign-offs are needed. */
  approve: (id: string) => post<ApprovalBatch>(`${BATCHES}/${encodeURIComponent(id)}/approve`, {}),
  reject: (id: string, reason: string) =>
    post<ApprovalBatch>(`${BATCHES}/${encodeURIComponent(id)}/reject`, { reason }),
  cancel: (id: string) => post<ApprovalBatch>(`${BATCHES}/${encodeURIComponent(id)}/cancel`, {}),
  /**
   * The sole member approves their own group with a reason and a fresh code
   * from their authenticator app; every pending member is applied.
   */
  selfApprove: (id: string, input: { reason: string; code?: string }) =>
    post<ApprovalBatch>(`${BATCHES}/${encodeURIComponent(id)}/self-approve`, input),
  /**
   * Leave one member out: its request is rejected with the reason, the rest
   * of the group stays pending (closed as rejected when none is left).
   */
  leaveOut: (id: string, findingId: string, reason: string) =>
    post<ApprovalBatch>(
      `${BATCHES}/${encodeURIComponent(id)}/items/${encodeURIComponent(findingId)}/reject`,
      { reason }
    ),
}

/** Most requests and groups one bulk decision takes (the API's limit). */
export const APPROVAL_BULK_MAX = 100

/** What happened to one id of a bulk decision. */
export interface ApprovalBulkItem {
  id: string
  kind: 'approval' | 'batch'
  outcome: 'approved' | 'signed' | 'rejected' | 'skipped' | 'failed'
  /** Why it was skipped or failed (a stable code). */
  code?: string
  message?: string
  status?: string
}

/** POST /approvals/bulk/approve and /bulk/reject: every id and the counts. */
export interface ApprovalBulkResult {
  results: ApprovalBulkItem[]
  approved: number
  signed: number
  rejected: number
  skipped: number
  failed: number
}

export interface ApprovalBulkSelection {
  approval_ids: string[]
  batch_ids: string[]
}

/**
 * Decide many requests and groups at once. Each id goes through its own
 * single path on the server; approve asks for a recent sign-in once for the
 * call (the API client prompts and retries).
 */
export const approvalBulkApi = {
  approve: (sel: ApprovalBulkSelection) =>
    post<ApprovalBulkResult>('/api/v1/approvals/bulk/approve', sel),
  reject: (sel: ApprovalBulkSelection, reason: string) =>
    post<ApprovalBulkResult>('/api/v1/approvals/bulk/reject', { ...sel, reason }),
}
