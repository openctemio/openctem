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
