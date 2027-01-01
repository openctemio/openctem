import { FINDINGS_CLOSED_STATUSES } from './list-defaults'
import type { FindingStatus } from '../types'

/**
 * "Not seen": later checks no longer report an open finding. It does not mean
 * the finding is fixed, and no text built on this may suggest it is.
 */

/** When an open finding was last seen, once later checks no longer report it. */
export function notSeenSince(f: {
  observation?: 'present' | 'stale'
  status: FindingStatus
  lastSeenAt?: string
}): string | undefined {
  const closed = (FINDINGS_CLOSED_STATUSES as readonly string[]).includes(f.status)
  return !closed && f.observation === 'stale' ? f.lastSeenAt || undefined : undefined
}

/** A not-seen finding worth asking about: known exploited, or priority P0. */
export function retestIsUrgent(f: { isInKev?: boolean; priorityClass?: string }): boolean {
  return !!f.isInKev || f.priorityClass === 'P0'
}
