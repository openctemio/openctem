import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import CrownJewelsPage from '../page'

const reload = vi.fn()
const designate = vi.fn()
let hookState: { data?: unknown; error?: unknown; isLoading: boolean } = { isLoading: false }
const allAssetsCalls: Array<[string | undefined, boolean | undefined]> = []

vi.mock('@/features/crown-jewels/api/use-crown-jewels', () => ({
  useCrownJewels: () => ({ ...hookState, mutate: reload }),
  useAllAssets: (search?: string, enabled?: boolean) => {
    allAssetsCalls.push([search, enabled])
    return { data: undefined }
  },
  useDesignateCrownJewel: () => ({ trigger: designate, isMutating: false }),
  useUndesignateCrownJewel: () => ({ trigger: vi.fn(), isMutating: false }),
}))
let scoped = false
vi.mock('@/features/scoping/api', () => ({
  useScopingSummary: () => ({ data: { scoped } }),
}))
vi.mock('@/lib/permissions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/permissions')>()),
  useHasPermission: () => canWrite,
  usePermissions: () => ({
    can: (p: string) => p !== 'assets:write' || canWrite,
    permissions: [],
    isLoading: false,
  }),
  Can: ({ children, permission }: { children: React.ReactNode; permission: string }) =>
    permission === 'assets:write' && !canWrite ? null : children,
}))
vi.mock('@/features/shared/components/gated-section-tabs', () => ({ GatedSectionTabs: () => null }))
vi.mock('@/context/risk-scoring-provider', () => ({
  useRiskThresholds: () => ({ critical: 90, high: 70, medium: 40, low: 10 }),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

let canWrite = true

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const asset = {
  id: 'a1',
  name: 'Payments DB',
  type: 'database',
  risk_score: 80,
  properties: { business_impact_score: 90, business_impact_notes: 'Card data lives here' },
}

describe('crown jewels page', () => {
  beforeEach(() => {
    canWrite = true
    scoped = false
    hookState = { data: { data: [asset], total: 1 }, isLoading: false }
    allAssetsCalls.length = 0
    reload.mockClear()
  })

  it('opens the edit form with the stored business impact notes', async () => {
    const user = userEvent.setup()
    render(<CrownJewelsPage />)
    await user.click(screen.getByRole('button', { name: 'Actions for Payments DB' }))
    await user.click(await screen.findByRole('menuitem', { name: 'Edit' }))
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).getByLabelText(/business impact notes/i)).toHaveValue(
      'Card data lives here'
    )
  })

  it('shows the stored notes in the sheet and has no Dependencies tab', async () => {
    const user = userEvent.setup()
    render(<CrownJewelsPage />)
    await user.click(screen.getByText('Payments DB'))
    const sheet = await screen.findByRole('dialog')
    expect(within(sheet).getByText('Card data lives here')).toBeInTheDocument()
    expect(within(sheet).queryByText(/dependencies/i)).toBeNull()
  })

  it('readers keep View details: their one row action is a button, never a one-item menu', () => {
    canWrite = false
    render(<CrownJewelsPage />)
    expect(screen.queryByRole('button', { name: 'Actions for Payments DB' })).toBeNull()
    expect(screen.getByRole('button', { name: 'View details' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Edit' })).toBeNull()
  })

  it("says an empty register is only the reader's part when they are limited", () => {
    scoped = true
    hookState = { data: { data: [], total: 0 }, isLoading: false }
    render(<CrownJewelsPage />)
    expect(screen.getAllByText('No crown jewels in your part').length).toBeGreaterThan(0)
    expect(screen.queryByText('No crown jewels yet')).toBeNull()
  })

  it('shows an error with retry instead of the empty state when the load fails', async () => {
    hookState = { error: new Error('boom'), isLoading: false }
    const user = userEvent.setup()
    render(<CrownJewelsPage />)
    expect(screen.queryByText('No crown jewels yet')).toBeNull()
    await user.click(screen.getByRole('button', { name: /retry/i }))
    expect(reload).toHaveBeenCalled()
  })

  it('counts the register total in the tile, not the rows loaded, and links past the cap', () => {
    // 340 crown jewels, 100 rows loaded (the register stopped at its cap).
    const rows = Array.from({ length: 100 }, (_, i) => ({
      ...asset,
      id: `a${i}`,
      name: `Jewel ${i}`,
    }))
    hookState = { data: { data: rows, total: 340 }, isLoading: false }
    render(<CrownJewelsPage />)
    const tile = screen.getByRole('button', { name: /crown jewels/i, pressed: true })
    expect(tile).toHaveTextContent('340')
    expect(screen.getByRole('link', { name: /open all 340/i })).toHaveAttribute(
      'href',
      '/assets?is_crown_jewel=true'
    )
  })

  it('shows a crown jewel rated medium as critical, and says where that comes from', async () => {
    hookState = {
      data: { data: [{ ...asset, criticality: 'medium' }], total: 1 },
      isLoading: false,
    }
    const user = userEvent.setup()
    render(<CrownJewelsPage />)
    const row = screen.getByText('Payments DB').closest('tr')!
    expect(row).toHaveTextContent('Critical')
    expect(row).not.toHaveTextContent('Medium')
    await user.click(screen.getByText('Payments DB'))
    const sheet = await screen.findByRole('dialog')
    expect(
      within(sheet).getByText('Own rating: Medium. Critical because it is a crown jewel.')
    ).toBeInTheDocument()
  })

  it('has no impact score column and keeps a stored score under Other details', async () => {
    const user = userEvent.setup()
    render(<CrownJewelsPage />)
    expect(screen.queryByRole('columnheader', { name: /business impact/i })).toBeNull()
    await user.click(screen.getByText('Payments DB'))
    const sheet = await screen.findByRole('dialog')
    expect(within(sheet).getByText('Other details')).toBeInTheDocument()
    expect(within(sheet).getByText('Business impact score')).toBeInTheDocument()
    expect(within(sheet).getByText('90')).toBeInTheDocument()
  })

  it('sends no impact score when the notes are saved', async () => {
    const user = userEvent.setup()
    render(<CrownJewelsPage />)
    await user.click(screen.getByRole('button', { name: 'Actions for Payments DB' }))
    await user.click(await screen.findByRole('menuitem', { name: 'Edit' }))
    const dialog = await screen.findByRole('dialog')
    await user.click(within(dialog).getByRole('button', { name: 'Save changes' }))
    expect(designate).toHaveBeenCalledWith({
      assetId: 'a1',
      businessImpactNotes: 'Card data lives here',
    })
  })

  it('keeps the designate picker idle until the dialog opens', async () => {
    const user = userEvent.setup()
    render(<CrownJewelsPage />)
    expect(allAssetsCalls.every(([, enabled]) => enabled === false)).toBe(true)
    await user.click(screen.getByRole('button', { name: /designate crown jewel/i }))
    expect(allAssetsCalls.at(-1)?.[1]).toBe(true)
  })
})
