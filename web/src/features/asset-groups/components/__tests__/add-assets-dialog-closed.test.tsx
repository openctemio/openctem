import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const reads = vi.hoisted(() => ({ list: [] as string[], loading: false, capped: false }))

vi.mock('@/features/assets/hooks/use-assets', () => ({
  useAssets: (filters?: { skip?: boolean }) => {
    if (filters?.skip) return { assets: [], total: 0, totalPages: 1, isLoading: false }
    reads.list.push('assets')
    return reads.loading
      ? { assets: [], total: 0, totalPages: 1, isLoading: true, hasLoaded: false }
      : {
          assets: ALPHA,
          total: reads.capped ? 10_000 : 1,
          totalCapped: reads.capped,
          totalPages: 1,
          isLoading: false,
          hasLoaded: true,
        }
  },
}))
vi.mock('@/features/asset-types/api/use-asset-type-api', () => ({
  useActiveAssetTypes: (enabled = true) => {
    if (enabled) reads.list.push('asset types')
    return { assetTypes: [], isLoading: false }
  },
}))

import { AddAssetsDialog } from '../edit-group'

const ALPHA = [{ id: 'a1', name: 'alpha.example.com', type: 'domain', riskScore: 10 }]

globalThis.IntersectionObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof IntersectionObserver

const dialog = (open: boolean, onOpenChange = vi.fn()) => (
  <AddAssetsDialog
    open={open}
    onOpenChange={onOpenChange}
    groupName="Core"
    groupAssets={[]}
    onSubmit={vi.fn()}
  />
)

beforeEach(() => {
  reads.list = []
  reads.loading = false
  reads.capped = false
})

describe('AddAssetsDialog', () => {
  it('reads nothing while it is closed', () => {
    const { rerender } = render(dialog(false))
    expect(reads.list).toEqual([])
    rerender(dialog(true))
    expect(new Set(reads.list)).toEqual(new Set(['assets', 'asset types']))
  })

  it('says that it loads, not that there are no assets', () => {
    reads.loading = true
    const { rerender } = render(dialog(true))
    // The total is left out until it is known, never "0 total".
    expect(screen.getByText('"Core" - 0 in group')).toBeInTheDocument()
    expect(screen.getByText('Loading assets...')).toBeInTheDocument()
    expect(screen.queryByText('No assets available')).toBeNull()

    reads.loading = false
    rerender(dialog(true))
    expect(screen.getByText('"Core" - 0 in group, 1 total')).toBeInTheDocument()
  })

  it('says "10,000+" when the count of all assets stopped', () => {
    reads.capped = true
    render(dialog(true))
    expect(screen.getByText('"Core" - 0 in group, 10,000+ total')).toBeInTheDocument()
  })

  it('starts clean when it is opened again', async () => {
    const { rerender } = render(dialog(true))
    await userEvent.type(screen.getByRole('searchbox'), 'alp')
    await userEvent.click(screen.getByText('alpha.example.com'))
    expect(screen.getByRole('button', { name: 'Add 1 asset' })).toBeInTheDocument()

    rerender(dialog(false))
    expect(screen.queryByRole('dialog')).toBeNull()
    rerender(dialog(true))
    expect(screen.getByRole('searchbox')).toHaveValue('')
    expect(screen.queryByRole('button', { name: 'Add 1 asset' })).toBeNull()
  })

  it('closes with its Close button', async () => {
    const onOpenChange = vi.fn()
    render(dialog(true, onOpenChange))
    // The dialog has a second one, the X in its header.
    for (const close of screen.getAllByRole('button', { name: 'Close' }))
      await userEvent.click(close)
    expect(onOpenChange.mock.calls).toEqual([[false], [false]])
  })
})
