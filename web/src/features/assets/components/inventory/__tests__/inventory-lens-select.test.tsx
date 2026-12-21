/**
 * The inventory's lens token: it reads the open lens with its count, lists
 * only lenses that hold assets, and choosing one writes `?lens=` (the page
 * heading is the lens's name, from the same filter).
 */
import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { InventoryLensSelect, filtersForLens } from '../inventory-lens-select'
import { parseInventoryFilters } from '../../../lib/inventory-url'
import type { AssetTypeRegistry } from '@/features/asset-types/lib/asset-registry'

const REGISTRY = {
  lenses: [
    { id: 'external_surface', label: 'External surface' },
    { id: 'applications', label: 'Applications' },
    { id: 'data', label: 'Data' },
  ],
  types: [
    { type: 'subdomain', label: 'Subdomain', lens: 'external_surface' },
    { type: 'application', label: 'Application', lens: 'applications' },
    { type: 'unclassified', label: 'Unclassified', class: 'other' },
  ],
} as unknown as AssetTypeRegistry
const STATS = { subdomain: 1360, application: 4, unclassified: 1 }

function setup(qs: string) {
  const onChange = vi.fn()
  render(
    <InventoryLensSelect
      registry={REGISTRY}
      total={1365}
      byTypeSubType={STATS}
      filters={parseInventoryFilters(new URLSearchParams(qs))}
      onChange={onChange}
    />
  )
  return onChange
}

describe('InventoryLensSelect', () => {
  it('shows the open lens with its count, without opening the menu', () => {
    setup('lens=external_surface')
    expect(screen.getByRole('button', { name: /External surface 1,360/ })).toBeTruthy()
  })

  it('shows All assets by default', () => {
    setup('')
    expect(screen.getByRole('button', { name: /All assets 1,365/ })).toBeTruthy()
  })

  it('hides lenses with no asset and sets the lens on choosing one', async () => {
    const onChange = setup('')
    await userEvent.click(screen.getByRole('button', { name: /All assets/ }))
    expect(screen.queryByRole('menuitemradio', { name: /^Data/ })).toBeNull()
    await userEvent.click(screen.getByRole('menuitemradio', { name: /^Applications/ }))
    expect(onChange).toHaveBeenCalledWith(expect.objectContaining({ lens: 'applications' }))
  })
})

describe('filtersForLens', () => {
  it('lens to filter: a lens sets lens, Other sets types, All clears both; search and sort stay', () => {
    const base = parseInventoryFilters(new URLSearchParams('q=web&criticalities=high&lens=data'))
    const lens = filtersForLens(base, { patch: { lens: 'applications' } })
    expect(lens.lens).toBe('applications')
    expect(lens.search).toBe('web')
    expect(lens.criticalities).toBeUndefined()
    expect(filtersForLens(base, { patch: { types: ['unclassified'] } }).types).toEqual([
      'unclassified',
    ])
    const all = filtersForLens(base, { patch: {} })
    expect(all.lens).toBeUndefined()
    expect(all.types).toBeUndefined()
  })
})
