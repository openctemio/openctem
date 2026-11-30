'use client'

import { useTranslation } from '@/context/i18n-provider'
import { LockedChipAction } from '@/features/shared/components/filter-chips-row'
import { RemovableFilterChip } from '@/features/shared/components/removable-filter-chip'

/**
 * What the default inventory hides, as the locked filter token first in the
 * filter row: names awaiting review and names marked not ours (attribution,
 * RFC-036). "Show" lists every attribution, and the row then shows an ordinary
 * removable attribution chip instead; "Review" opens the queue where the names
 * awaiting review are decided. This chip is not dismissible, because it states
 * what the list leaves out.
 *
 * It renders only when something is hidden: with no count (unknown while other
 * filters apply, or still loading) or a count of 0 there is nothing to state,
 * and a chip claiming otherwise would be false.
 */
export function InventoryHiddenChip({
  count,
  onShowAll,
}: {
  /** How many it hides; the chip is absent unless this is above 0. */
  count?: number
  onShowAll: () => void
}) {
  const { t } = useTranslation()
  if (count === undefined || count <= 0) return null
  // The shared filter token, as the provider addresses beside it: the hint
  // on its lock mark, Show and Review after the text.
  return (
    <RemovableFilterChip
      data-testid="inventory-hidden-chip"
      text={t(
        'assets.hidden.chipCount',
        '{count, plural, one {# name hidden} other {# names hidden}}',
        { count }
      )}
      locked
      lockedHint={t(
        'assets.hidden.hint',
        'Discovery adds names passively until a scope entry covers them. Names awaiting review and names marked not yours are left out of this list. Review decides the ones awaiting review.'
      )}
    >
      <LockedChipAction onClick={onShowAll}>{t('assets.hidden.show', 'Show')}</LockedChipAction>
      <LockedChipAction href="/attack-surface/review">
        {t('assets.hidden.review', 'Review')}
      </LockedChipAction>
    </RemovableFilterChip>
  )
}
