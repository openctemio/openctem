// The list's title names the starter view it shows
// (server/docs/specs/starter-view-title.md): exactly one starter view's
// filters, and nothing else that filters, name the list after that view.
import { describe, expect, it } from 'vitest'
import { QUICK_PRESETS, exactStarterView } from '../inventory-facets'
import { parseInventoryFilters } from '../inventory-url'

const parse = (qs: string) => parseInventoryFilters(new URLSearchParams(qs))
const id = (qs: string) => exactStarterView(parse(qs), QUICK_PRESETS)?.id

describe('the starter view a list shows', () => {
  it('is Mine for owned_by=me alone (R1, scenario 1)', () => {
    expect(id('owned_by=me')).toBe('mine')
  })

  it('is Unowned for has_owner=false alone (R1, scenario 2)', () => {
    expect(id('has_owner=false')).toBe('unowned')
  })

  it('is every starter view on its own filters', () => {
    for (const p of QUICK_PRESETS) {
      expect(exactStarterView({ ...p.apply }, QUICK_PRESETS)?.id, p.id).toBe(p.id)
    }
  })

  it('is none with a search on top (R2, scenario 3)', () => {
    expect(id('owned_by=me&search=api')).toBeUndefined()
  })

  it('is none with another filter or a second starter view (R2, scenario 4)', () => {
    expect(id('owned_by=me&has_owner=false')).toBeUndefined()
    expect(id('owned_by=me&criticality=high')).toBeUndefined()
  })

  it('ignores the sort, page and page size (R3, scenario 5)', () => {
    expect(id('owned_by=me&sort=-risk_score&page=2&page_size=50')).toBe('mine')
  })

  it('is none on the plain list', () => {
    expect(id('')).toBeUndefined()
  })
})
