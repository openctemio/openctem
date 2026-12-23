import type { CheckGroup, CheckLevel, TrialKind } from '../types'

export type DecisionBlock =
  | { kind: 'advise_only' }
  | { kind: 'decided' }
  | { kind: 'cannot_tell' }
  | { kind: 'per_reason' }
  | { kind: 'open_sample'; left: number }

/**
 * Why this group cannot be decided yet, or null. The server refuses the same
 * cases; the page says it before the person presses.
 */
export function decisionBlock(
  group: CheckGroup,
  level: CheckLevel,
  reasonKey?: string
): DecisionBlock | null {
  if (level === 'advise') return { kind: 'advise_only' }
  if (group.decided) return { kind: 'decided' }
  if (group.verdict === 'cannot_tell') return { kind: 'cannot_tell' }
  if (group.per_reason && !reasonKey) return { kind: 'per_reason' }
  const opened = new Set(group.opened)
  const left = group.sample.filter((id) => !opened.has(id)).length
  if (left > 0) return { kind: 'open_sample', left }
  // Nothing to look at is not the same as having looked.
  if (group.sample.length === 0) return { kind: 'open_sample', left: 1 }
  return null
}

/**
 * The kinds of finding the check goes on with: those that passed the trial,
 * and those it says too little about when the person chose them. One that did
 * not pass never goes on.
 */
export function runnableKinds(
  kinds: TrialKind[],
  chosen: string[]
): { kinds: string[]; findings: number } {
  const go = kinds.filter(
    (k) => k.left > 0 && (k.says === 'good' || (k.says === 'too_little' && chosen.includes(k.kind)))
  )
  return { kinds: go.map((k) => k.kind), findings: go.reduce((sum, k) => sum + k.left, 0) }
}
