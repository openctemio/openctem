// "Mine" on the asset list (server/docs/specs/assets-i-own.md): a starter
// view that sets owned_by=me and nothing else, read from the URL wherever it
// was set, and sent to the API as the one value "me".
import { describe, expect, it } from 'vitest'
import { buildAssetQueryParams } from '../../hooks/use-assets'
import { QUICK_PRESETS, deactivatePreset } from '../inventory-facets'
import {
  countActiveFilters,
  parseInventoryFilters,
  serializeInventoryFilters,
} from '../inventory-url'

const parse = (qs: string) => parseInventoryFilters(new URLSearchParams(qs))
const mine = () => {
  const p = QUICK_PRESETS.find((x) => x.id === 'mine')
  if (!p) throw new Error('preset mine not found')
  return p
}

describe('owned_by in the asset list URL', () => {
  it('reads and writes owned_by=me', () => {
    const f = parse('owned_by=me')
    expect(f.ownedBy).toBe('me')
    expect(serializeInventoryFilters(f).get('owned_by')).toBe('me')
    expect(countActiveFilters(f)).toBe(1)
  })

  it('drops any other value, so a link cannot name another person', () => {
    expect(parse('owned_by=00000000-0000-0000-0000-000000000001').ownedBy).toBeUndefined()
    expect(parse('owned_by=my_team').ownedBy).toBeUndefined()
    expect(serializeInventoryFilters(parse('owned_by=someone')).has('owned_by')).toBe(false)
  })

  it('is sent to the API as owned_by=me', () => {
    expect(buildAssetQueryParams({ ownedBy: 'me' })).toEqual({ owned_by: 'me' })
    expect(buildAssetQueryParams({})).toEqual({})
  })
})

describe('the Mine starter view', () => {
  it('sits beside Unowned and has a translated label', () => {
    const ids = QUICK_PRESETS.map((p) => p.id)
    expect(ids).toContain('mine')
    expect(ids.indexOf('mine')).toBe(ids.indexOf('unowned') + 1)
    expect(mine().label).toBe('Mine')
    expect(mine().labelKey).toBe('assets.views.mine')
  })

  it('stores only owned_by=me, nothing about the person who saved it', () => {
    expect(mine().apply).toEqual({ ownedBy: 'me' })
  })

  it('is checked whenever owned_by=me is set, from any place', () => {
    expect(mine().isActive(parse('owned_by=me'))).toBe(true)
    expect(mine().isActive(parse('owned_by=me&types=domain&q=api'))).toBe(true)
    expect(mine().isActive(parse(''))).toBe(false)
    expect(mine().isActive(parse('has_owner=false'))).toBe(false)
  })

  it('turns off without touching the other filters', () => {
    const next = deactivatePreset(parse('owned_by=me&types=domain'), mine())
    expect(next.ownedBy).toBeUndefined()
    expect(next.types).toEqual(['domain'])
  })
})
