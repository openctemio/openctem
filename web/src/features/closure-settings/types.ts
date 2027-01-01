/** How the platform closes findings without a person (GET/PUT /organization/settings/closure). */
export type ClosingMode = 'auto' | 'review' | 'off'

export const CLOSING_MODES: ClosingMode[] = ['auto', 'review', 'off']

/** How much proof a person needs to close a finding by hand. */
export type ProofToClose = 'none' | 'critical' | 'high' | 'every'

export const PROOF_LEVELS: ProofToClose[] = ['none', 'critical', 'high', 'every']

/** The proof level in force (never saved reads as none). */
export function effectiveProof(s: Pick<ClosureSettings, 'proof_to_close'>): ProofToClose {
  return s.proof_to_close ? s.proof_to_close : 'none'
}

export interface ClosureSettings {
  /** In force; empty (never saved) means auto, as for a new organization. */
  mode?: ClosingMode | ''
  critical_auto_close: boolean
  /** Proof needed to close by hand; empty (never saved) means none. A lower level waits. */
  proof_to_close?: ProofToClose | ''
  /** A loosening chosen less than 24 hours ago, taking effect at pending_at. */
  pending_mode?: ClosingMode
  pending_critical_auto_close?: boolean
  pending_at?: string
  /** A lower proof level chosen less than 24 hours ago, in force from pending_proof_at. */
  pending_proof_to_close?: ProofToClose
  pending_proof_at?: string
}

/** The mode in force (never saved reads as auto). */
export function effectiveMode(s: Pick<ClosureSettings, 'mode'>): ClosingMode {
  return s.mode ? s.mode : 'auto'
}

const RANK: Record<ClosingMode, number> = { off: 0, review: 1, auto: 2 }

/** Whether going from current to next lets the platform close more alone (it then waits 24 hours). */
export function loosens(
  current: Pick<ClosureSettings, 'mode' | 'critical_auto_close'>,
  next: Pick<ClosureSettings, 'mode' | 'critical_auto_close'>
): boolean {
  if (RANK[effectiveMode(next)] > RANK[effectiveMode(current)]) return true
  return next.critical_auto_close && !current.critical_auto_close
}
