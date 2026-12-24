import { describe, expect, it } from 'vitest'
import { buildAssetQueryParams } from '../../hooks/use-assets'
import {
  asksForOutOfScope,
  attributionQuery,
  parseInventoryFilters,
  serializeInventoryFilters,
  statusQuery,
} from '../inventory-url'

const parse = (qs: string) => parseInventoryFilters(new URLSearchParams(qs))

describe('assets out of scope', () => {
  it('are left out unless the URL says otherwise', () => {
    expect(parse('').outOfScope).toBeUndefined()
    expect(parse('out_of_scope=nonsense').outOfScope).toBeUndefined()
    const f = parse('q=fragile&out_of_scope=include')
    expect(f.outOfScope).toBe('include')
    expect(serializeInventoryFilters(f).get('out_of_scope')).toBe('include')
    expect(buildAssetQueryParams({ outOfScope: 'only' })).toEqual({ out_of_scope: 'only' })
    expect(buildAssetQueryParams({ outOfScope: 'exclude' })).toEqual({})
  })

  it('include archived ones and those marked not yours once shown', () => {
    const f = parse('out_of_scope=include')
    expect(statusQuery(f)).toContain('archived')
    expect(attributionQuery(f)).toEqual(['approved', 'rejected'])
    // A chosen status or attribution stays as chosen.
    expect(statusQuery(parse('out_of_scope=include&statuses=active'))).toEqual(['active'])
    expect(attributionQuery(parse('out_of_scope=only&attribution=candidate'))).toEqual([
      'candidate',
    ])
  })

  it('are not counted as hidden when the filter asks for them', () => {
    expect(asksForOutOfScope(parse('scope_status=excluded'))).toBe(true)
    expect(asksForOutOfScope(parse('monitoring_state=irrelevant'))).toBe(true)
    expect(asksForOutOfScope(parse('monitoring_state=monitored'))).toBe(false)
    expect(asksForOutOfScope(parse('q=fragile'))).toBe(false)
  })
})
