/**
 * Optimistic concurrency on finding writes.
 *
 * Every write of a finding moves its row_version. A write sent with
 * If-Match: "<row_version>" is refused with 409 FINDING_CHANGED when someone
 * else changed the finding since it was loaded; the page then reloads the
 * finding and says so, instead of overwriting the other person's change.
 */

import { ApiClientError } from '@/lib/api/error-handler'
import type { ApiRequestOptions } from '@/lib/api/types'

export const FINDING_CHANGED_CODE = 'FINDING_CHANGED'

/** A finding write the API refused because the finding changed meanwhile. */
export function isFindingChanged(error: unknown): boolean {
  return error instanceof ApiClientError && error.code === FINDING_CHANGED_CODE
}

/** Request options that make a write conditional on the version shown. */
export function ifMatchRowVersion(rowVersion?: number): ApiRequestOptions | undefined {
  if (rowVersion === undefined || rowVersion === null || !Number.isFinite(rowVersion)) {
    return undefined
  }
  return { headers: { 'If-Match': `"${rowVersion}"` } }
}

/** A write's input with the version of the finding it was decided on. */
export type WithRowVersion<T> = T & { rowVersion?: number }

/** Splits the version off a write's input. */
export function splitRowVersion<T extends object>(
  arg: WithRowVersion<T>
): [Omit<WithRowVersion<T>, 'rowVersion'>, number | undefined] {
  const { rowVersion, ...body } = arg
  return [body, rowVersion]
}

/** What the API says the finding is now, from a 409 FINDING_CHANGED. */
export interface FindingConflictCurrent {
  rowVersion?: number
  status?: string
  severity?: string
  /** null: nobody is assigned now. */
  assigneeId?: string | null
}

export function findingConflictCurrent(error: unknown): FindingConflictCurrent | undefined {
  if (!isFindingChanged(error)) return undefined
  const d = (error as ApiClientError).details as Record<string, unknown> | undefined
  if (!d) return undefined
  return {
    rowVersion: typeof d.row_version === 'number' ? d.row_version : undefined,
    status: typeof d.status === 'string' ? d.status : undefined,
    severity: typeof d.severity === 'string' ? d.severity : undefined,
    assigneeId: typeof d.assignee_id === 'string' ? d.assignee_id : null,
  }
}

/**
 * Runs a conditional finding write; when it is refused because the finding
 * moved on but the field this write is about did not change (the person's
 * own comment, a watcher, enrichment), sends it once more on the new version.
 * A change of the field itself is a real conflict and is thrown as is.
 */
export async function writeOverUnrelatedChange<T>(
  write: () => Promise<T>,
  fieldUnchanged: (current: FindingConflictCurrent) => boolean,
  adopt: (rowVersion: number) => void
): Promise<T> {
  try {
    return await write()
  } catch (error) {
    const current = findingConflictCurrent(error)
    if (!current || current.rowVersion === undefined || !fieldUnchanged(current)) throw error
    adopt(current.rowVersion)
    return await write()
  }
}
