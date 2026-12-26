import { describe, it, expect, vi, beforeEach } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'

import type { LastModelChangeResponse } from '../../types/settings.types'

type Change = NonNullable<LastModelChangeResponse['change']>
const api = vi.hoisted(() => ({ change: null as unknown }))
vi.mock('../../api/use-last-model-change', () => ({ useLastModelChange: () => api.change }))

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
  assets: [{ id: 'a1', name: 'vpn.example.com', priority_class: 'P0', open_findings: 7 }],
  assets_total: 4,
}
const show = (c: Change | null) => {
  api.change = c
  return render(<LastModelChangeSection tenantId="t1" />)
}

describe('last change of the priority model', () => {
  beforeEach(() => vi.clearAllMocks())

  it('says what moved and names the assets behind it', () => {
    show(change)
    expect(screen.getByText(/Priorities changed on/)).toBeInTheDocument()
    expect(screen.getByText('Findings moved up')).toBeInTheDocument()
    expect(screen.getByText('12')).toBeInTheDocument()
    expect(screen.getByText('New P0')).toBeInTheDocument()
    expect(screen.getByText('3')).toBeInTheDocument()
    expect(screen.queryByText('Findings moved down')).not.toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'vpn.example.com' })).toHaveAttribute(
      'href',
      expect.stringContaining('a1')
    )
    expect(screen.getByRole('link', { name: 'New P0: 3' })).toHaveAttribute(
      'href',
      '/findings?p0_by_scoring_change=42&practice=all&state=all'
    )
    expect(screen.queryByText(/whole organization|you can see/)).not.toBeInTheDocument()
    expect(screen.queryByText(/Still running/)).not.toBeInTheDocument()
  })

  const many = (n: number) =>
    Array.from({ length: n }, (_, i) => ({ ...change.assets[0], id: `a${i}`, name: `host-${i}` }))
  const rows = () => screen.getAllByRole('link', { name: /^host-/ }).length

  it('shows five assets, then all it has and the count of the rest', () => {
    show({ ...change, assets: many(20), assets_total: 200 })
    expect(rows()).toBe(5)
    expect(screen.queryByText('180 more assets')).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Show more' }))
    expect(rows()).toBe(20)
    expect(screen.getByText('180 more assets')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Show less' }))
    expect(rows()).toBe(5)
  })

  it('has no button when five or fewer are all', () => {
    show({ ...change, assets: many(5), assets_total: 5 })
    expect(rows()).toBe(5)
    expect(screen.queryByRole('button')).not.toBeInTheDocument()
  })

  it('tells a limited reader what the totals and the list cover, without a count of the rest', () => {
    show({ ...change, limited: true, assets: many(20), assets_total: 30 })
    expect(screen.getByText('Totals for the whole organization.')).toBeInTheDocument()
    expect(screen.getByText('Assets you can see.')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Show more' }))
    expect(screen.queryByText(/more assets/)).not.toBeInTheDocument()
    expect(screen.getByText('Only the most urgent are listed.')).toBeInTheDocument()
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
