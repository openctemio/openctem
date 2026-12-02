/**
 * Per-branch state of a finding on the finding page: whether it is still open
 * on each branch, fixed there, or on a branch nobody scanned for a while, and
 * the "fixed on the default branch, still on a release branch" summary.
 * The server decides the state (its `state`); a response without it falls back
 * to the branch status.
 */

import type { FindingBranchSighting } from '../types'

export type BranchState = 'open' | 'fixed' | 'not_scanned'

export interface BranchRow {
  branch: FindingBranchSighting
  state: BranchState
  /** ISO date the state refers to: when it was fixed, or last scanned. Empty when open. */
  since: string
}

export interface BackportSummary {
  /** The default branch the finding is fixed on. */
  fixedOn: string
  /** The protected branches it is still open on. */
  stillOn: string[]
}

export function branchState(b: FindingBranchSighting): BranchState {
  if (b.state === 'open' || b.state === 'fixed' || b.state === 'not_scanned') return b.state
  return b.status === 'open' ? 'open' : 'fixed'
}

export function branchRows(branches: FindingBranchSighting[]): BranchRow[] {
  return branches.map((branch) => {
    const state = branchState(branch)
    const since =
      state === 'fixed'
        ? branch.resolvedAt || branch.lastSeenAt
        : state === 'not_scanned'
          ? branch.lastSeenAt
          : ''
    return { branch, state, since }
  })
}

/**
 * Set when the default branch is fixed and a protected branch is still open
 * (or not scanned lately, which is still open). Feature branches never count.
 */
export function backportSummary(branches: FindingBranchSighting[]): BackportSummary | null {
  const def = branches.find((b) => b.isDefault)
  if (!def || branchState(def) !== 'fixed') return null
  const stillOn = branches
    .filter((b) => !b.isDefault && b.isProtected && branchState(b) !== 'fixed')
    .map((b) => b.name)
  return stillOn.length > 0 ? { fixedOn: def.name, stillOn } : null
}
