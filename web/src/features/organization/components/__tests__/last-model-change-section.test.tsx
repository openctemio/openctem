import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'

import type { LastModelChangeResponse } from '../../types/settings.types'

type Change = NonNullable<LastModelChangeResponse['change']>
const api = vi.hoisted(() => ({ change: null as unknown }))
vi.mock('../../api/use-last-model-change', () => ({ useLastModelChange: () => api.change }))

const { LastModelChangeSection } = await import('../last-model-change-section')

const change: Change = {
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
    expect(screen.getByText('3 more assets')).toBeInTheDocument()
    expect(screen.queryByText(/Still running/)).not.toBeInTheDocument()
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
