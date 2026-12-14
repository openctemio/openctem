import type { ApprovalBatch } from '../api/use-approval-batches'

/**
 * How many findings a group's decision still changes. A pending group counts
 * its waiting members (a member left out no longer belongs to the decision);
 * a decided group keeps the number it was decided with.
 */
export function waitingMemberCount(batch: ApprovalBatch): number {
  if (batch.status !== 'pending') return batch.member_count
  if (batch.members) return batch.members.filter((m) => m.status === 'pending').length
  return batch.pending_count ?? batch.member_count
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
