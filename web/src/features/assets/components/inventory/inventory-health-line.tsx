'use client'

/**
 * Inventory health on the inventory's title row: how many assets miss the
 * details or the link their type should have, how many pairs look like
 * duplicates and how many were not seen lately, each a link to the list
 * that fixes it (the Needs attention reasons, the stale filter). No score,
 * no page of its own.
 *
 * The figures come from the Needs attention summary (one read, shared with
 * the tab's number), counted with each list's own filter in the reader's
 * data scope, so a figure is always its list's total. Only figures above
 * zero are shown; with none the line is not drawn.
 *
 * Design: server/docs/architecture/inventory-health.md.
 */

import { Fragment, useMemo } from 'react'
import Link from '@/components/link'
import { useTranslation } from '@/context/i18n-provider'
import { ASSET_ATTENTION_REASONS } from '@/config/section-tabs'
import { formatNumber } from '@/lib/app-locale'
import { useVisibleSectionTabs } from '@/lib/permissions'
import { safeHref } from '@/lib/safe-href'
import { cn } from '@/lib/utils'
import { useInventoryHealth, type InventoryHealthFigure } from '../attention/use-attention-count'

/** The inventory filtered to assets not seen lately (the server counts the same params). */
export const NOT_SEEN_LATELY_HREF = '/assets?statuses=stale'

interface FigureDef {
  id: InventoryHealthFigure
  /** ICU plural of `count`, after the number. */
  key: string
  fallback: string
  href: string
}

const FIGURES: readonly FigureDef[] = [
  {
    id: 'missing_details',
    key: 'assets.health.missingDetails',
    fallback: '{count, plural, one {asset misses details} other {assets miss details}}',
    href: '/assets/attention/missing-details',
  },
  {
    id: 'missing_link',
    key: 'assets.health.missingLink',
    fallback: '{count, plural, one {asset misses a link} other {assets miss a link}}',
    href: '/assets/attention/missing-link',
  },
  {
    id: 'duplicates',
    key: 'assets.health.duplicates',
    fallback: '{count, plural, one {possible duplicate} other {possible duplicates}}',
    href: '/assets/duplicates',
  },
  {
    id: 'not_seen_lately',
    key: 'assets.health.notSeenLately',
    fallback: '{count, plural, one {not seen lately} other {not seen lately}}',
    href: NOT_SEEN_LATELY_HREF,
  },
]

export function InventoryHealthLine({ className }: { className?: string }) {
  const { t } = useTranslation()
  // The duplicates figure follows its reason's gate (module, permission);
  // the others are lists of the inventory itself.
  const visible = useVisibleSectionTabs(ASSET_ATTENTION_REASONS)
  const showsDuplicates = useMemo(() => visible.some((r) => r.id === 'duplicates'), [visible])
  const figures = useInventoryHealth()
  if (!figures) return null

  const shown = FIGURES.filter((f) => {
    if (f.id === 'duplicates' && !showsDuplicates) return false
    return (figures[f.id]?.count ?? 0) > 0
  })
  if (shown.length === 0) return null

  return (
    <p
      data-testid="inventory-health"
      className={cn('min-w-0 truncate text-xs text-muted-foreground', className)}
    >
      <span className="sr-only">{t('assets.health.label', 'Inventory health')}: </span>
      {shown.map((f, i) => {
        const info = figures[f.id]!
        const n = info.capped
          ? t('common.listCount.capped', '{count}+', { count: formatNumber(info.count) })
          : formatNumber(info.count)
        return (
          <Fragment key={f.id}>
            {i > 0 && ', '}
            <Link
              href={safeHref(f.href) ?? '/assets'}
              data-figure={f.id}
              className="underline-offset-2 hover:text-foreground hover:underline"
            >
              {n} {t(f.key, f.fallback, { count: info.count })}
            </Link>
          </Fragment>
        )
      })}
    </p>
  )
}
