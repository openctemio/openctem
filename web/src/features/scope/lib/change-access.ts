/**
 * What the viewer's data scope lets them do to one scope entry or exclusion
 * (`change_access` of the API, which decides again on every change):
 *
 * - `all`: they see every asset it reaches.
 * - `own_pending`: their own request that waits for approval; they may correct
 *   or withdraw it, not put it into effect.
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
