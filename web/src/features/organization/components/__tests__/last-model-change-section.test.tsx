import { describe, it, expect, vi, beforeEach } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'

import type { LastModelChangeResponse } from '../../types/settings.types'

type Change = NonNullable<LastModelChangeResponse['change']>
const api = vi.hoisted(() => ({
  change: null as unknown,
  error: undefined as unknown,
  retry: vi.fn(),
}))
vi.mock('../../api/use-last-model-change', () => ({ useLastModelChange: () => api }))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

const { LastModelChangeSection } = await import('../last-model-change-section')

const change: Change = {
  id: 42,
  limited: false,
  at: '2026-12-26T10:00:00Z',
  finished: true,
  findings_checked: 40,
  findings_raised: 12,
  raised_to_p0: 3,
  findings_lowered: 0,
  deadlines_tightened: 5,
  assets: [
    {
      id: 'a1',
      name: 'vpn.example.com',
      priority_class: 'P0',
      open_findings: 7,
      exposure: 'private',
    },
  ],
  assets_total: 4,
}
const show = (c: Change | null) => {
  api.change = c
  return render(<LastModelChangeSection tenantId="t1" />)
}

describe('last change of the priority model', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    api.error = undefined
  })

  it('says that the read failed, instead of looking like no change', () => {
    api.error = new Error('The server is busy now.')
    show(null)
    expect(screen.getByRole('heading', { name: 'Priority changes' })).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: /try again|retry/i }))
    expect(api.retry).toHaveBeenCalled()
  })

  it('keeps the figures when a later read fails', () => {
    api.error = new Error('The server is busy now.')
    show(change)
    expect(screen.getByRole('link', { name: 'vpn.example.com' })).toBeInTheDocument()
    expect(screen.queryByRole('heading', { name: 'Priority changes' })).not.toBeInTheDocument()
  })

  const many = (n: number) =>
    Array.from({ length: n }, (_, i) => ({ ...change.assets[0], id: `a${i}`, name: `host-${i}` }))
  const rows = () => screen.getAllByRole('link', { name: /^host-/ }).length

  it('shows the four figures and links the one that has a list', () => {
    show(change)
    expect(screen.getByText(/Priorities changed on/)).toBeInTheDocument()
    const tiles = [...document.querySelectorAll('[data-slot=metric-tile]')].map(
      (e) => e.textContent
    )
    expect(tiles).toEqual([
      'Findings moved up12',
      'New P03',
      'Findings moved down0',
      'Due dates moved earlier5',
    ])
    expect(screen.getByRole('link', { name: /New P0/ })).toHaveAttribute(
      'href',
      '/findings?p0_by_scoring_change=42&practice=all&state=all'
    )
    // Only one of the four opens a list, so it looks like a link at rest.
    expect(screen.getByText('3')).toHaveClass('underline')
    expect(screen.getByText('12')).not.toHaveClass('underline')
    expect(screen.queryByText(/whole organization|you can see/)).not.toBeInTheDocument()
    expect(screen.queryByText(/Still running/)).not.toBeInTheDocument()
  })

  it('lists an asset with its class, open findings and recorded exposure', () => {
    show({ ...change, assets_total: 1 })
    expect(screen.getByRole('link', { name: 'vpn.example.com' })).toHaveAttribute(
      'href',
      '/assets/a1'
    )
    expect(screen.getByRole('link', { name: '7 open findings' })).toHaveAttribute(
      'href',
      expect.stringContaining('asset_id=a1')
    )
    expect(screen.getByText('Private')).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: /See all/ })).not.toBeInTheDocument()
  })

  it('opens the asset list with the same condition for the rest', () => {
    show({ ...change, assets: many(5), assets_total: 200 })
    expect(rows()).toBe(5)
    expect(screen.getByRole('link', { name: 'See all 200 assets' })).toHaveAttribute(
      'href',
      '/assets?internet_facing=true&has_findings=true&exposures=restricted%2Cprivate%2Cisolated%2Cunknown'
    )
  })

  it('tells a limited reader what the totals and the list cover, without a count of all', () => {
    show({ ...change, limited: true, assets: many(5), assets_total: 30 })
    expect(screen.getByText('Totals for the whole organization.')).toBeInTheDocument()
    expect(screen.getByText('Assets you can see.')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'See all' })).toBeInTheDocument()
    expect(screen.queryByText(/30/)).not.toBeInTheDocument()
  })

  it('has no table without an asset', () => {
    show({ ...change, assets: [], assets_total: 0 })
    expect(screen.queryByText('Assets that caused it')).not.toBeInTheDocument()
  })

  it('says that it still runs', () => {
    show({ ...change, finished: false })
    expect(screen.getByText(/Still running/)).toBeInTheDocument()
  })

  it('shows nothing when nothing moved', () => {
    const quiet = { ...change, findings_raised: 0, raised_to_p0: 0, deadlines_tightened: 0 }
    expect(show(quiet).container).toBeEmptyDOMElement()
    expect(show(null).container).toBeEmptyDOMElement()
  })
})
