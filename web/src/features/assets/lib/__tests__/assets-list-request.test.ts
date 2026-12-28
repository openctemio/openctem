import { describe, expect, it } from 'vitest'
import { isAssetsList } from '../../../../../e2e/helpers/assets-list'
import { buildAssetQueryParams, type AssetSearchFilters } from '../../hooks/use-assets'
import { toSearchFilters } from '../inventory-search-filters'

const request = (filters: AssetSearchFilters) =>
  `https://app.example.com/api/v1/assets?${new URLSearchParams(buildAssetQueryParams(filters))}`

// The browser tests find the list among the requests of the assets page by
// what its rows carry (web/e2e/helpers/assets-list.ts). If the list stops
// asking for it, this test says so, not a timeout in the browser run.
describe('the assets list request the browser tests wait for', () => {
  it.each([
    ['the default list', {}],
    ['a sorted, filtered page', { sort: '-finding_count', page: 3, search: 'web' }],
    ['a list of one row', { pageSize: 1 }],
    ['only assets out of scope', { outOfScope: 'only' as const }],
  ])('recognises %s', (_, filters) => {
    expect(isAssetsList(request(toSearchFilters(filters)))).toBe(true)
  })

  it('leaves out a request that only counts', () => {
    const count = { ...toSearchFilters({}), withTriage: false, page: 1, pageSize: 1 }
    expect(isAssetsList(request(count))).toBe(false)
    expect(isAssetsList('https://app.example.com/api/v1/assets/stats?with_triage=true')).toBe(false)
  })
})
