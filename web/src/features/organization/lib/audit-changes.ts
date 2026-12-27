import type { AuditChanges } from '../types/audit.types'

/** What the server records in place of a secret (internal/app/audit/settings_diff.go). */
export const HIDDEN_VALUE = '[changed]'

export interface AuditFieldChange {
  /** The field path as recorded, e.g. "security.mfa_required". */
  field: string
  before: unknown
  after: unknown
}

/**
 * The fields an audit event changed, by path. A field recorded with the same
 * value on both sides did not change and is left out, except a secret, whose
 * recorded values are always the same mark.
 */
export function auditFieldChanges(changes: AuditChanges | null | undefined): AuditFieldChange[] {
  const before = changes?.before ?? {}
  const after = changes?.after ?? {}
  return [...new Set([...Object.keys(before), ...Object.keys(after)])]
    .sort()
    .map((field) => ({ field, before: before[field], after: after[field] }))
    .filter((c) => c.after === HIDDEN_VALUE || JSON.stringify(c.before) !== JSON.stringify(c.after))
}

/** "security.mfa_required" as "Security: mfa required". */
export function auditFieldLabel(field: string): string {
  const text = field.replaceAll('_', ' ').replaceAll('.', ': ')
  return text.charAt(0).toUpperCase() + text.slice(1)
}
