import { describe, expect, it } from 'vitest'
import { exposureItemParams, exposureItemStatsUrl, filtersFromParams } from '../exposure-items'

const from = (out_of_scope: string) =>
  filtersFromParams({
    severity: '',
    state: 'active',
    category: '',
    monitoring: 'all',
    primary: '',
    asset: '',
    out_of_scope,
  })

describe('exposures of assets out of scope', () => {
  it('are left out unless the URL says otherwise', () => {
    expect(exposureItemParams(from('')).has('out_of_scope')).toBe(false)
    expect(exposureItemParams(from('nonsense')).has('out_of_scope')).toBe(false)
    expect(exposureItemParams(from('include')).get('out_of_scope')).toBe('include')
  })

  it('are counted with the same filters as the list', () => {
    const url = exposureItemStatsUrl({ ...from(''), outOfScope: 'only' })
    expect(url).toContain('state=active')
    expect(url).toContain('out_of_scope=only')
  })
})
