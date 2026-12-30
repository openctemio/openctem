/**
 * CSV export of the inventory as filtered (research/77): every matching asset,
 * not just the page on screen, with the core columns and, for a one-type
 * list, that type's attributes. The rows come from the same data-scoped list
 * endpoint as the table; cells go through exportToCsv's formula guard.
 */
import { toast } from 'sonner'
import { exportToCsv, type ExportFieldConfig } from '@/hooks/use-csv-export'
import { ASSET_CRITICALITY_LEVELS } from '@/lib/criticality'
import { propertyLabel } from '@/features/asset-types/lib/property-schema'
import type { TypeView } from '@/features/asset-types/lib/type-view'
import { fetchAllAssets, type AssetSearchFilters, type TextOrder } from '../hooks/use-assets'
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

/** Lowest first, as the API orders them; not rated stands before low. */
const CRITICALITY_ORDER: string[] = [...ASSET_CRITICALITY_LEVELS].reverse()
const EXPOSURE_ORDER: string[] = ['isolated', 'private', 'restricted', 'public']

/** A time as a number, or undefined when it is not set. */
const time = (v: string | undefined) => (v ? Date.parse(v) || undefined : undefined)

/** Every field the API sorts assets by, as a value of the row in the API's order. */
export const SORT_VALUE: Record<string, (a: Asset) => string | number | undefined> = {
  id: (a) => a.id,
  name: (a) => a.name,
  type: (a) => a.type,
  status: (a) => a.status,
  scope: (a) => a.scope,
  criticality: (a) => CRITICALITY_ORDER.indexOf(a.criticality),
  exposure: (a) => EXPOSURE_ORDER.indexOf(a.exposure),
  risk_score: (a) => a.riskScore,
  finding_count: (a) => a.findingCount,
  provider: (a) => a.provider || undefined,
  sync_status: (a) => a.syncStatus || undefined,
  first_seen: (a) => time(a.firstSeen),
  last_seen: (a) => time(a.lastSeen),
  created_at: (a) => time(a.createdAt),
  updated_at: (a) => time(a.updatedAt),
  last_synced: (a) => time(a.lastSyncedAt),
}

/** Unset stands last here in both directions; elsewhere first when descending. */
const UNSET_LAST = new Set(['last_synced'])

/**
 * How the database orders text depends on how it was set up; the API says it.
 * By language, its exact rules may still differ a little from the browser's.
 */
const LANGUAGE = new Intl.Collator('en')

/** The order of the UTF-8 bytes: by whole characters, not by UTF-16 units. */
function compareBytes(a: string, b: string): number {
  const [x, y] = [Array.from(a), Array.from(b)]
  for (let i = 0; i < x.length && i < y.length; i++) {
    if (x[i] !== y[i]) return x[i].codePointAt(0)! - y[i].codePointAt(0)!
  }
  return x.length - y.length
}

/** The rows in the order of the list ("-risk_score,name"); equal ones by id, as there. */
export function sortLikeList(
  rows: Asset[],
  sort: string | undefined,
  textOrder: TextOrder | undefined
): Asset[] {
  const compareText = textOrder === 'language' ? LANGUAGE.compare : compareBytes
  const keys = [...(sort ? sort.split(',') : []), 'id'].flatMap((k) => {
    const field = k.replace(/^-/, '')
    if (!Object.hasOwn(SORT_VALUE, field)) return []
    const desc = k.startsWith('-')
    return [{ value: SORT_VALUE[field], desc, unsetLast: UNSET_LAST.has(field) }]
  })
  return [...rows].sort((a, b) => {
    for (const { value, desc, unsetLast } of keys) {
      const [x, y] = [value(a), value(b)]
      let order: number
      if (x === undefined || y === undefined) {
        order = Number(x === undefined) - Number(y === undefined)
        if (unsetLast && order) return order
      } else {
        order =
          typeof x === 'string' && typeof y === 'string' ? compareText(x, y) : Number(x) - Number(y)
      }
      if (order) return desc ? -order : order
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
  const { assets, limited, textOrder } = await fetchAllAssets(rest)
  if (limited) toast.warning(exportLimitedText(t, assets.length))
  const name = view ? view.plural.toLowerCase().replace(/[^a-z0-9]+/g, '-') : 'assets'
  exportToCsv(
    sortLikeList(assets, sort, textOrder),
    inventoryExportFields(view),
    exportFileName(name, assets.length, limited),
    t
  )
}
