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
 * It states the rule and no figure: the list's answer does not say how many it
 * leaves out, and a difference of totals is not that number.
 */
export function InventoryHiddenChip({ onShowAll }: { onShowAll: () => void }) {
  const { t } = useTranslation()
  // The shared filter token, as the provider addresses beside it: the hint
  // on its lock mark, Show and Review after the text.
  return (
    <RemovableFilterChip
      data-testid="inventory-hidden-chip"
      text={t('assets.hidden.chip', 'Confirmed assets only')}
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
