'use client'

import { useTranslation } from '@/context/i18n-provider'
import { LockedChipAction } from '@/features/shared/components/filter-chips-row'
import { formatTotal } from '@/features/shared/lib/capped-count'
import { RemovableFilterChip } from '@/features/shared/components/removable-filter-chip'

/**
 * Provider addresses (research/531): addresses inside ranges a provider
 * shares with many organizations, kept with their history but not the
 * organization's assets. The default inventory leaves them out.
 *
 * Drawn as the shared filter token the active filters use, first in the
 * chips row under the search:
 * - hidden (the default): "Provider addresses hidden (65)" with Show, which
 *   lists only them (attribution=provider_address); rendered only when the
 *   count is above 0;
 * - shown: "Provider addresses shown" with Hide, which goes back to the
 *   default list. The list then shows no other chip for that filter.
 */
export function InventoryProviderChip({
  count,
  capped = false,
  shown = false,
  onShow,
  onHide,
}: {
  count?: number
  /** The count stopped there: more are hidden. */
  capped?: boolean
  /** The list shows only provider addresses now. */
  shown?: boolean
  onShow: () => void
  onHide?: () => void
}) {
  const { t } = useTranslation()
  if (!shown && (count === undefined || count <= 0)) return null
  const hint = t(
    'assets.providerAddresses.hint',
    'Addresses inside ranges a provider shares with many organizations. They are third-party infrastructure: kept with their history, left out of this list and of your totals.'
  )
  const text = shown
    ? t('assets.providerAddresses.chipShown', 'Provider addresses shown')
    : t('assets.providerAddresses.chipHidden', 'Provider addresses hidden ({count})', {
        count: formatTotal(count ?? 0, capped, t),
      })
  return (
    // The hint is on the token's lock mark (a tooltip, and its accessible name).
    <RemovableFilterChip data-testid="inventory-provider-chip" text={text} locked lockedHint={hint}>
      {shown ? (
        <LockedChipAction onClick={onHide}>
          {t('assets.providerAddresses.hide', 'Hide')}
        </LockedChipAction>
      ) : (
        <LockedChipAction onClick={onShow}>
          {t('assets.providerAddresses.show', 'Show')}
        </LockedChipAction>
      )}
    </RemovableFilterChip>
  )
}
