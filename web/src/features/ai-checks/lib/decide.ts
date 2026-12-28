import type { CheckLevel, GroupItem, GroupView, TrialKind } from '../types'

export type DecisionBlock =
  | { kind: 'advise_only' }
  | { kind: 'decided' }
  | { kind: 'cannot_tell' }
  | { kind: 'per_reason' }
  | { kind: 'open_sample'; left: number }

/** The findings of the sample this reader has not opened, in the server's order. */
export function unopened(
  group: Pick<GroupView, 'sample'>,
  openedHere: ReadonlySet<string> = new Set()
): GroupItem[] {
  return group.sample.filter((f) => !f.opened && !openedHere.has(f.finding_id))
}

/**
 * Why this group, or the reason of it that `group` holds, cannot be decided
 * yet, or null. The server refuses the same cases; the page says it before
 * the person presses.
 */
export function decisionBlock(
  group: GroupView,
  level: CheckLevel,
  { reason = '', openedHere }: { reason?: string; openedHere?: ReadonlySet<string> } = {}
): DecisionBlock | null {
  if (level === 'advise') return { kind: 'advise_only' }
  if (group.waiting === 0) return { kind: 'decided' }
  if (group.verdict === 'cannot_tell') return { kind: 'cannot_tell' }
  if (group.per_reason && !reason) return { kind: 'per_reason' }
  const left = unopened(group, openedHere).length
  if (left > 0) return { kind: 'open_sample', left }
  // Nothing to look at is not the same as having looked.
  if (group.sample.length === 0) return { kind: 'open_sample', left: 1 }
  return null
}

/** The trial neither passed nor failed it: the person may let the AI go on. */
export const mayInclude = (k: Pick<TrialKind, 'says'>) =>
  k.says === 'too_little' || k.says === 'none_false'

/**
 * The kinds of finding the check goes on with: those that passed the trial,
 * and those it could not say enough about when the person chose them. One that
 * did not pass never goes on.
 */
export function runnableKinds(
  kinds: TrialKind[],
  chosen: string[]
): { kinds: string[]; findings: number } {
  const go = kinds.filter(
    (k) => k.left !== 0 && (k.says === 'good' || (mayInclude(k) && chosen.includes(k.kind)))
  )
  return { kinds: go.map((k) => k.kind), findings: go.reduce((sum, k) => sum + (k.left ?? 0), 0) }
}
