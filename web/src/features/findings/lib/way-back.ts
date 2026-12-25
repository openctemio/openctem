import type { TransitionDecision } from '../api/use-finding-transitions'
import { requiresApproval, type FindingStatus } from '../types'

/**
 * Whether a finding may go back to the status it had, from the moves the
 * server offers now. Undo is offered only then. A status that needs approval
 * is reached by its request; for any other one a move that only files a
 * request is not a way back.
 */
export function hasWayBack(moves: readonly TransitionDecision[], back: FindingStatus): boolean {
  const byRequest = requiresApproval(back)
  return moves.some((m) => m.to === back && m.allowed && (byRequest || m.mode !== 'request'))
}
