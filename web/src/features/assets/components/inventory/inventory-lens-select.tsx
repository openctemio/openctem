'use client'

/**
 * The inventory's lens as a filter token at the start of the list toolbar:
 * "View: External surface 1,360". The menu lists All assets, each lens that
 * holds an asset, then Other, with counts. A lens sets `?lens=` (Other sets
 * `?types=`), the page heading names it, and a saved view keeps it.
 */

import { useMemo } from 'react'
import { FilterSelect } from '@/features/shared/components/filter-select'
import { useTranslation } from '@/context/i18n-provider'
import { formatNumber } from '@/lib/app-locale'
import type { AssetTypeRegistry } from '@/features/asset-types/lib/asset-registry'
import {
  activeLens,
  assetQuickViews,
  lensCounts,
  type AssetQuickView,
} from '../../lib/inventory-lenses'
import type { InventoryFilters } from '../../lib/inventory-url'

/** The filters after choosing `view`: its lens or types; the search, sort and page size stay. */
export function filtersForLens(
  filters: InventoryFilters,
  view: Pick<AssetQuickView, 'patch'>
): InventoryFilters {
  return {
    search: filters.search,
    sort: filters.sort,
    pageSize: filters.pageSize,
    lens: view.patch.lens,
    types: view.patch.types as InventoryFilters['types'],
  }
}

export function InventoryLensSelect({
  registry,
  total,
  byTypeSubType,
  filters,
  onChange,
}: {
  registry: AssetTypeRegistry | undefined
  /** Assets in the inventory (the default list's total). */
  total: number
  /** The data-scoped stats by type and sub-type, for the lens counts. */
  byTypeSubType: Record<string, number> | undefined
  filters: InventoryFilters
  onChange: (next: InventoryFilters) => void
}) {
  const { t } = useTranslation()
  const counts = useMemo(() => lensCounts(registry, byTypeSubType), [registry, byTypeSubType])
  const views = useMemo(() => assetQuickViews(registry, total, counts), [registry, total, counts])
  // Without the registry every type would land in Other: wait for it. One
  // choice is no choice.
  if (!registry || views.length < 2) return null
  const active = activeLens(filters, counts) ?? ''
  return (
    <FilterSelect<string>
      label={t('assets.quickView.nav', 'Asset views')}
      value={active}
      clearable={false}
      foldLabel
      allLabel={t('assets.quickView.all', 'All assets')}
      options={views.map((v) => {
        const label =
          v.key === 'all'
            ? t('assets.quickView.all', 'All assets')
            : t(`assets.lens.${v.key}`, v.label)
        // The open lens reads with its count in the token itself.
        return v.key === active
          ? { value: v.key, label: `${label} ${formatNumber(v.count)}` }
          : { value: v.key, label, count: v.count }
      })}
      onChange={(key) => {
        const view = views.find((v) => v.key === key)
        if (view) onChange(filtersForLens(filters, view))
      }}
    />
  )
}
