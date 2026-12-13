import type { SuppressionApprovalRefusal } from '../types'

type Translate = (key: string, fallback?: string, vars?: Record<string, string | number>) => string

/** translate() returns the key itself when nothing matches. */
function has(t: Translate, key: string): boolean {
  return t(key, '\u0000') !== '\u0000'
}

/**
 * Why the viewer cannot approve a pending rule, in the words the approve call
 * would answer with: errors.<code>.<reason> (requester, asset_owner, ...),
 * then errors.<code>, then a general sentence.
 */
export function approvalRefusalText(t: Translate, refusal: SuppressionApprovalRefusal): string {
  if (/^[A-Z_]+$/.test(refusal.code)) {
    if (/^[a-z][a-z0-9_]*$/.test(refusal.reason)) {
      const key = `errors.${refusal.code}.${refusal.reason}`
      if (has(t, key)) return t(key)
    }
    const key = `errors.${refusal.code}`
    if (has(t, key)) return t(key)
  }
  if (refusal.code === 'NO_ELIGIBLE_APPROVER') {
    return t(
      'findingApprovals.refusal.no_eligible_approver',
      'Nobody eligible can complete this approval. Add an approver or change the security pool.'
    )
  }
  return t('errors.APPROVER_NOT_ELIGIBLE', 'You cannot approve this request.')
}
