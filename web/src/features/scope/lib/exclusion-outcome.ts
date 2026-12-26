/**
 * What adding exclusions did, in one notice. Only an exclusion whose status
 * is `active` keeps scans away: one that waits for approval, or that was on
 * the list already but lifted, ended or refused, does not, and the notice
 * says so (docs/specs/out-of-scope-waiting.md). Every place that adds
 * exclusions uses this.
 */
import type { BulkExclusionsResponse, ExclusionResult } from '@/features/assets/api/triage-api'
import type { Translate } from './scope-codes'

export interface ExclusionApproval {
  eligible_approver_count?: number
  eligible_approvers?: { name?: string }[]
}

const NAMED = 3

export const inEffect = (r: Pick<ExclusionResult, 'result' | 'status'>) =>
  r.result !== 'refused' && r.status === 'active'

/** Who can approve it, as one sentence; nothing when the server did not say. */
export function whoApprovesText(t: Translate, a?: ExclusionApproval | null): string {
  if (!a) return ''
  const count = a.eligible_approver_count ?? 0
  if (count === 0)
    return t('scope.approvers.nobody', 'Nobody else in your organization can approve it.')
  const names = (a.eligible_approvers ?? []).map((p) => p.name).filter(Boolean) as string[]
  if (names.length === 0)
    return t(
      'scope.approvers.countN',
      '{n, plural, one {# member} other {# members}} can approve it.',
      { n: count }
    )
  const shown = names.slice(0, NAMED).join(', ')
  return names.length > NAMED
    ? t('scope.approvers.namesMore', 'Can approve: {names} and {more} more.', {
        names: shown,
        more: names.length - NAMED,
      })
    : t('scope.approvers.names', 'Can approve: {names}.', { names: shown })
}

export interface ExclusionNotice {
  tone: 'success' | 'warning' | 'error'
  message: string
  description?: string
}

/**
 * `markedNotOurs`: whether the item at an index was also marked not ours one
 * by one. That decision needs no approval and the scan gate refuses such an
 * asset, so the notice must not say that scans still reach it.
 */
export function exclusionNotice(
  t: Translate,
  res: BulkExclusionsResponse,
  markedNotOurs: (index: number) => boolean = () => false
): ExclusionNotice {
  const results = res.results ?? []
  const count = (f: (r: ExclusionResult) => boolean) => results.filter(f).length
  const added = count((r) => r.result === 'created' && inEffect(r))
  const already = count((r) => r.result === 'exists' && inEffect(r))
  const waiting = results.filter((r) => r.result !== 'refused' && r.status === 'pending')
  const off = count((r) => r.result === 'exists' && r.status !== 'active' && r.status !== 'pending')
  const refused = count((r) => r.result === 'refused')
  const notHeld = results.map((r, i) => ({ r, marked: markedNotOurs(i) }))
  const reached = notHeld.filter(({ r, marked }) => r.status === 'pending' && !marked).length
  const marked = notHeld.filter(
    ({ r, marked: m }) => m && r.result !== 'refused' && !inEffect(r)
  ).length

  const message = [
    waiting.length > 0 &&
      t(
        'scope.excluded.waiting',
        'Not in effect yet: {count, plural, one {# entry waits} other {# entries wait}} for approval',
        { count: waiting.length }
      ),
    added > 0 &&
      t(
        'scope.excluded.added',
        '{count, plural, one {# entry} other {# entries}} added to out of scope',
        { count: added }
      ),
    already > 0 && t('scope.excluded.already', '{count} already out of scope', { count: already }),
    off > 0 &&
      t('scope.excluded.off', '{count} already on the list but not in effect', { count: off }),
    refused > 0 && t('scope.excluded.refused', '{count} refused', { count: refused }),
  ]
    .filter(Boolean)
    .join('. ')

  const description = [
    reached > 0 &&
      t(
        'scope.excluded.stillReached',
        'Scans can still reach {count, plural, one {it} other {# of them}} until somebody approves.',
        { count: reached }
      ),
    marked > 0 &&
      t(
        'scope.excluded.markedNotOurs',
        '{count} marked not ours: no new active scan starts on {count, plural, one {it} other {them}}.',
        { count: marked }
      ),
    waiting.some((r) => r.needs_full_access) &&
      `${t('scope.approvers.fullAccess', 'The approver needs access to all assets')}.`,
    waiting.length > 0 && whoApprovesText(t, res.approval),
    off > 0 &&
      t(
        'scope.excluded.offHint',
        'Scans can still reach what is not in effect; change that on the Scope page.'
      ),
  ]
    .filter(Boolean)
    .join(' ')

  const works = added + already + waiting.length
  return {
    tone:
      waiting.length > 0 || off > 0 || (refused > 0 && works > 0)
        ? 'warning'
        : refused > 0
          ? 'error'
          : 'success',
    message,
    description: description || undefined,
  }
}
