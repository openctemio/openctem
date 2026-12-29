// Every filter the asset list reads from its address reaches the list's
// read, so a link never shows the wrong assets without a word. The read is
// one function (toSearchFilters) behind the rows, the total, the export,
// "Save filter as group", "Add all matching" and saved views.
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it, vi } from 'vitest'
import { ASSET_LENSES, ASSET_PROPERTIES } from '@/features/asset-types/registry.generated'
import { buildAssetQueryParams } from '../../hooks/use-assets'
import { toSearchFilters } from '../inventory-search-filters'
import { toSearchFilters as pageToSearchFilters } from '../../components/inventory/all-assets-inventory'
import { parseInventoryFilters, type InventoryFilters } from '../inventory-url'
import { TABS_LENS, withTab } from '../inventory-tabs'

const fetchAllAssets = vi.hoisted(() =>
  vi.fn(async (_f?: Record<string, unknown>) => ({ assets: [], limited: false }))
)
vi.mock('../../hooks/use-assets', async (orig) => ({
  ...(await orig<object>()),
  fetchAllAssets: (f?: Record<string, unknown>) => fetchAllAssets(f),
}))
vi.mock('@/hooks/use-csv-export', () => ({ exportToCsv: vi.fn() }))
vi.mock('sonner', () => ({ toast: { warning: vi.fn() } }))

import { exportInventory } from '../inventory-export'

const ID = '00000000-0000-4000-8000-000000000001'
const lens = ASSET_LENSES.find((l) => l.id !== TABS_LENS)?.id ?? 'applications'
const prop = Object.keys(ASSET_PROPERTIES)[0]

/** A URL that sets every filter the page reads from its address. */
const FULL = [
  'types=domain',
  'criticalities=high',
  'statuses=active',
  'scopes=external',
  'exposures=public',
  'tags=a',
  'exclude_tags=b',
  'data_classifications=public',
  'environments=production',
  'providers=aws',
  `business_unit_ids=${ID}`,
  'attribution=candidate',
  'scope_status=in_scope',
  'monitoring_state=monitored',
  'liveness=alive',
  'discovered_by=tenant_scanned',
  'technology=nginx',
  'technology_category=web_server',
  'has_owner=true',
  'owned_by=me',
  'is_control_plane=true',
  'internet_facing=true',
  'is_crown_jewel=true',
  'primary=true',
  'has_findings=true',
  'q=api',
  'sub_type=x',
  'sort=-risk_score',
  'last_seen_before=2026-01-02',
  'last_seen_after=2026-01-01',
  'expires_before=2026-02-02',
  'expires_after=2026-02-01',
  'program_assets=only',
  'freshness=stale',
  'resolution=resolving',
  'first_seen_after=2026-03-01',
  'first_seen_before=2026-03-02',
  `properties=${prop}:x`,
  `lens=${lens}`,
  'fq=type%20%3D%20domain',
  'group=network',
  `view=${ID}`,
  'mode=query',
  `owner=${ID}`,
  'out_of_scope=include',
  'tags_mode=all',
  'min_risk_score=10',
  'coverage=uncovered',
  'coverage_cause=no_sensor',
  'health=missing_details',
  'owner_confirmation=open',
  'technology_version=1.2',
  'page=2',
  'per_page=50',
].join('&')
/** The External surface lens keeps its type in ?tab=. */
const TABBED = `lens=${TABS_LENS}&tab=subdomain`

/**
 * What the page keeps from the address without it being a filter of the
 * read: the open saved view (its filter is opened into the others), the
 * network grouping (a way to show the same rows) and the search mode.
 */
const NOT_FILTERS = new Set(['view', 'group', 'queryMode'])

const parse = (qs: string) => parseInventoryFilters(new URLSearchParams(qs))
const read = (f: InventoryFilters) => toSearchFilters(withTab(f))

/** Every key the URL parser can set, from its source, so a new one is seen. */
function parsedKeys(): string[] {
  const src = readFileSync(join(__dirname, '..', 'inventory-url.ts'), 'utf8')
  const keys = new Set<string>()
  for (const block of src.matchAll(
    /const (?:ARRAY|BOOL|STRING)_PARAMS = \{([\s\S]*?)\} as const/g
  )) {
    for (const m of block[1].matchAll(/^\s*(\w+):\s*'/gm)) keys.add(m[1])
  }
  const body = src.slice(src.indexOf('export function parseInventoryFilters'))
  const end = body.indexOf('\n}\n')
  for (const m of body.slice(0, end).matchAll(/\bout\.(\w+)\s*(?:=|\?\?=)(?!=)/g)) keys.add(m[1])
  return [...keys]
}

describe('filters in the asset list address', () => {
  it('the sample URL sets every filter the parser reads', () => {
    const set = new Set([...Object.keys(parse(FULL)), ...Object.keys(parse(TABBED))])
    const missing = parsedKeys().filter((k) => !set.has(k))
    expect(missing, 'add these to FULL (or TABBED) in this test').toEqual([])
  })

  it('every one of them reaches the list read', () => {
    const forgotten: string[] = []
    for (const [qs, f] of [FULL, TABBED].map((qs) => [qs, parse(qs)] as const)) {
      for (const key of Object.keys(f)) {
        if (NOT_FILTERS.has(key)) continue
        const without = { ...f } as Record<string, unknown>
        delete without[key]
        if (JSON.stringify(read(f)) === JSON.stringify(read(without as InventoryFilters))) {
          forgotten.push(`${key} (${qs === FULL ? 'FULL' : 'TABBED'})`)
        }
      }
    }
    expect(forgotten, 'the list read ignores these address filters').toEqual([])
  })

  it('health and owner_confirmation reach the request', () => {
    expect(buildAssetQueryParams(read(parse('health=missing_details')))).toMatchObject({
      health: 'missing_details',
    })
    expect(buildAssetQueryParams(read(parse('health=missing_link')))).toMatchObject({
      health: 'missing_link',
    })
    expect(buildAssetQueryParams(read(parse('owner_confirmation=open')))).toMatchObject({
      owner_confirmation: 'open',
    })
  })

  it('health, owner_confirmation and Mine come through together, on the page as in lib', () => {
    const f = parse('health=missing_link&owner_confirmation=open&owned_by=me')
    for (const fn of [toSearchFilters, pageToSearchFilters]) {
      expect(buildAssetQueryParams(fn(f))).toMatchObject({
        health: 'missing_link',
        owner_confirmation: 'open',
        owned_by: 'me',
      })
    }
    expect(pageToSearchFilters).toBe(toSearchFilters)
  })

  it('health and owner_confirmation reach the export', async () => {
    await exportInventory(
      read(parse('health=missing_link&owner_confirmation=due')),
      null,
      (_k, text = '') => text
    )
    expect(fetchAllAssets).toHaveBeenCalledOnce()
    expect(fetchAllAssets.mock.calls[0][0]).toMatchObject({
      health: 'missing_link',
      ownerConfirmation: 'due',
    })
  })
})
