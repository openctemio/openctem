import type { ApprovalBatch } from '../api/use-approval-batches'

/**
 * How many findings a group's decision changes. A pending group counts its
 * waiting members (a member left out no longer belongs to the decision); an
 * approved group counts the members it approved (a member left out or
 * skipped was not); any other decided group keeps the number it was asked
 * for (a rejected group decided every member).
 */
export function waitingMemberCount(batch: ApprovalBatch): number {
  if (batch.status === 'approved') {
    if (batch.members) return batch.members.filter((m) => m.status === 'approved').length
    return batch.approved_count ?? batch.member_count
  }
  if (batch.status !== 'pending') return batch.member_count
  if (batch.members) return batch.members.filter((m) => m.status === 'pending').length
  return batch.pending_count ?? batch.member_count
}

/**
 * How many members an approved group did not approve: left out by an
 * approver, or skipped because the finding changed meanwhile. 0 for any
 * other group.
 */
export function notApprovedMemberCount(batch: ApprovalBatch): number {
  if (batch.status !== 'approved') return 0
  if (batch.members) return batch.members.filter((m) => m.status !== 'approved').length
  return (batch.left_out_count ?? 0) + (batch.skipped_count ?? 0)
}

/**
 * The label the server stores for a group asked from a selection of
 * findings: the number selected at that time, and the filter when there was
 * one ("3 findings, filter: severity: high"). The number is a snapshot, so
 * screens state the count from waitingMemberCount and take only the filter
 * from the label.
 */
const SELECTION_LABEL = /^\d+ findings?(?:, filter: ([\s\S]+))?$/

/**
 * The filter of a selection label; '' when the label has none. null when the
 * text is not a selection label (a task title, CVE ids).
 */
export function selectionLabelFilter(label: string | undefined): string | null {
  const m = SELECTION_LABEL.exec((label ?? '').trim())
  return m ? (m[1] ?? '').trim() : null
}
