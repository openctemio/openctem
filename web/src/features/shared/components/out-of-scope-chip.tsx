'use client'

import { EyeOff } from 'lucide-react'
import { useTranslation } from '@/context/i18n-provider'
import { LockedChip, LockedChipAction } from '@/features/shared/components/filter-chips-row'
import { formatNumber } from '@/lib/app-locale'
import type { OutOfScopeView } from '@/features/shared/lib/out-of-scope'

/**
 * A list never leaves out-of-scope rows out silently: while it does, this chip
 * says how many and offers Show; once shown, it offers Hide. Absent while the
 * count is unknown or zero.
 */
export function OutOfScopeChip({
  view,
  hiddenCount,
  searching = false,
  onChange,
}: {
  view: OutOfScopeView
  /** How many rows the list leaves out; read only while they are hidden. */
  hiddenCount?: number
  /** A search is on: the count is how many matches the list leaves out. */
  searching?: boolean
  onChange: (view: OutOfScopeView) => void
}) {
  const { t } = useTranslation()
  if (view === 'exclude') {
    if (!hiddenCount) return null
    return (
      <LockedChip
        data-testid="out-of-scope-chip"
        data-state="hidden"
        icon={EyeOff}
        actionLabel={t('common.outOfScope.show', 'Show')}
        onAction={() => onChange('include')}
      >
        {searching
          ? t(
              'common.outOfScope.matches',
              '{count, plural, one {# match is out of scope} other {# matches are out of scope}}',
              { count: hiddenCount }
            )
          : t('common.outOfScope.hiddenCount', 'Out of scope hidden ({count})', {
              count: formatNumber(hiddenCount),
            })}
      </LockedChip>
    )
  }
  return (
    <LockedChip
      data-testid="out-of-scope-chip"
      data-state={view}
      icon={null}
      actions={
        <>
          {view === 'only' && (
            <LockedChipAction onClick={() => onChange('include')}>
              {t('common.outOfScope.showAll', 'Show all')}
            </LockedChipAction>
          )}
          <LockedChipAction onClick={() => onChange('exclude')}>
            {t('common.outOfScope.hide', 'Hide')}
          </LockedChipAction>
        </>
      }
    >
      {view === 'only'
        ? t('common.outOfScope.only', 'Only out of scope')
        : t('common.outOfScope.shown', 'Out of scope shown')}
    </LockedChip>
  )
}
