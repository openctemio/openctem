/**
 * CSV export of the inventory as filtered (research/77): every matching asset,
 * not just the page on screen, with the core columns and, for a one-type
 * list, that type's attributes. The rows come from the same data-scoped list
 * endpoint as the table; cells go through exportToCsv's formula guard.
 */
import { toast } from 'sonner'
import { exportToCsv, type ExportFieldConfig } from '@/hooks/use-csv-export'
import { propertyLabel } from '@/features/asset-types/lib/property-schema'
import type { TypeView } from '@/features/asset-types/lib/type-view'
import { fetchAllAssets, type AssetSearchFilters } from '../hooks/use-assets'
import type { Asset } from '../types'
import { attributeText } from './attribute-value'
import { exportFileName, exportLimitedText } from '@/features/shared/lib/export-result'

/** The CSV columns: core fields, then the type's attributes (not objects). */
export function inventoryExportFields(view: TypeView | null): ExportFieldConfig<Asset>[] {
  const core: ExportFieldConfig<Asset>[] = [
    { header: 'Name', accessor: (a) => a.name },
    { header: 'Type', accessor: (a) => a.type },
    { header: 'Sub-type', accessor: (a) => a.subType ?? '' },
    { header: 'Criticality', accessor: (a) => a.criticality },
    { header: 'Exposure', accessor: (a) => a.exposure },
    { header: 'Status', accessor: (a) => a.status },
    { header: 'Owner', accessor: (a) => a.primaryOwner?.name ?? a.ownerRef ?? '' },
    // Empty for an asset never scored: its stored 0 is not a real score.
    { header: 'Risk score', accessor: (a) => (a.riskScored === false ? '' : a.riskScore) },
    // The same open set the list shows (research/271).
    { header: 'Open findings', accessor: (a) => a.findingCount },
    { header: 'Last seen', accessor: (a) => a.lastSeen },
    { header: 'Labels', accessor: (a) => (a.tags ?? []).join('; ') },
  ]
  const attributes = (view?.attributes ?? [])
    .filter((a) => a.kind !== 'object')
    .map((a): ExportFieldConfig<Asset> => ({
      header: propertyLabel(a.key),
      accessor: (asset) => attributeText(asset, a.key),
    }))
  return [...core, ...attributes]
}

const CRITICALITY_ORDER: string[] = ['low', 'medium', 'high', 'critical']
const EXPOSURE_ORDER: string[] = ['isolated', 'private', 'restricted', 'public']

/** The list's sortable fields as a value of the row, in the API's order. */
const SORT_VALUE: Record<string, (a: Asset) => string | number> = {
  name: (a) => a.name,
  type: (a) => a.type,
  criticality: (a) => CRITICALITY_ORDER.indexOf(a.criticality),
  exposure: (a) => EXPOSURE_ORDER.indexOf(a.exposure),
  risk_score: (a) => a.riskScore,
  finding_count: (a) => a.findingCount,
  last_seen: (a) => Date.parse(a.lastSeen) || 0,
}

/** The rows in the order of the list ("-risk_score,name"). */
export function sortLikeList(rows: Asset[], sort: string | undefined): Asset[] {
  const keys = (sort ?? '').split(',').flatMap((k) => {
    const value = SORT_VALUE[k.replace(/^-/, '')]
    return value ? [{ value, sign: k.startsWith('-') ? -1 : 1 }] : []
  })
  return [...rows].sort((a, b) => {
    for (const { value, sign } of keys) {
      const [x, y] = [value(a), value(b)]
      if (x !== y) return x < y ? -sign : sign
    }
    return 0
  })
}

/** Fetches every asset the filters match and downloads them as CSV. */
export async function exportInventory(
  filters: AssetSearchFilters,
  view: TypeView | null,
  t: Parameters<typeof exportLimitedText>[0]
): Promise<void> {
  const { page: _page, pageSize: _pageSize, sort, ...rest } = filters
  const { assets, limited } = await fetchAllAssets(rest)
  if (limited) toast.warning(exportLimitedText(t, assets.length))
  const name = view ? view.plural.toLowerCase().replace(/[^a-z0-9]+/g, '-') : 'assets'
  exportToCsv(
    sortLikeList(assets, sort),
    inventoryExportFields(view),
    exportFileName(name, assets.length, limited)
  )
}
