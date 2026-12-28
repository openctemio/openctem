/**
 * What the viewer's data scope lets them do to one scope entry or exclusion
 * (`change_access` of the API, which decides again on every change):
 *
 * - `all`: they see every asset it reaches.
 * - `own_pending`: their own request that waits for approval; they may withdraw
 *   it, and correct an entry, not put it into effect.
 * - `none`: it needs access to all assets.
 */
import type { RowAction } from '@/features/shared'
import { scopeErrorText, type Translate } from './scope-codes'

interface Changeable {
  change_access?: string
}

/** Why the viewer may not change it in any way, or undefined when they may. */
export function changeBlocked(t: Translate, item: Changeable): string | undefined {
  return item.change_access === 'none' || item.change_access === 'own_pending'
    ? scopeErrorText(t, 'SCOPE_ENTRY_NEEDS_FULL_ACCESS')
    : undefined
}

/** Why the viewer may not correct or withdraw it, or undefined when they may. */
export function correctionBlocked(t: Translate, item: Changeable): string | undefined {
  return item.change_access === 'none' ? changeBlocked(t, item) : undefined
}

/**
 * Why an exclusion waits for somebody with access to all assets.
 * `hidden_address` is set for the person who asked for it.
 */
export function exclusionWaitText(
  t: Translate,
  x: { hidden_address?: boolean; needs_confirm?: boolean }
): string {
  if (x.needs_confirm)
    return t(
      'scope.exclusion.waitsConfirm',
      'Still waits: it may close critical findings, so a person has to confirm it. Scans still reach it until then.'
    )
  return x.hidden_address
    ? t(
        'scope.exclusion.waitsHiddenAddress',
        'It also covers an address you cannot see, so someone with access to all assets has to approve it. Scans still reach it until then.'
      )
    : t(
        'scope.exclusion.waitsFullAccess',
        'Waits for approval by someone with access to all assets. Scans still reach it until then.'
      )
}

/**
 * Said where one exact name finds no further names under it. `canTurnOn`: the
 * viewer has access to all assets.
 */
export function noFurtherNamesText(t: Translate, canTurnOn: boolean): string {
  return canTurnOn
    ? t('scope.discoveryOff.canTurnOn', 'Finds no further names. You can turn it on.')
    : t('scope.discoveryOff.ask', 'Finds no further names. Ask an administrator to turn it on.')
}

/** The row action, disabled with the reason when there is one. */
export function blockedBy(reason: string | undefined, action: RowAction): RowAction {
  return reason ? { ...action, disabled: true, disabledReason: reason } : action
}
