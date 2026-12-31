import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import type { ApiSlaBasis } from '../../../api/finding-api.types'
import { FindingSlaLateBand } from '../finding-sla-late-band'

const basis = (over: Partial<ApiSlaBasis> = {}): ApiSlaBasis => ({
  policy_name: 'Default',
  policy_scope: 'organization',
  basis: 'priority',
  days: 2,
  kev_cap_days: 0,
  kev_capped: false,
  clock_started_at: '2026-12-05T12:00:00Z',
  clock_reason: 'first_detected',
  restarts: 0,
  ...over,
})

describe('FindingSlaLateBand', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    vi.setSystemTime(new Date('2026-12-26T12:00:00Z'))
  })
  afterEach(() => {
    vi.useRealTimers()
  })

  const text = (b: ApiSlaBasis | undefined, deadline: string | undefined, cls?: 'P0') => {
    const { container } = render(
      <FindingSlaLateBand finding={{ slaDeadline: deadline, slaBasis: b, priorityClass: cls }} />
    )
    return container.textContent
  }

  it('says how late, the date and the days the class has', () => {
    text(basis(), '2026-12-07T12:00:00Z', 'P0')
    expect(screen.getByText('SLA breached: 19 days overdue')).toBeInTheDocument()
    expect(
      screen.getByText(
        'Due Dec 7, 2026. P0 findings have 2 days, so this one is past its deadline.'
      )
    ).toBeInTheDocument()
  })

  it.each([
    ['the known exploited cap set the date', basis({ kev_capped: true, kev_cap_days: 1 })],
    ['an earlier priority set the date', basis({ earlier: true })],
    ['the severity set the date', basis({ basis: 'severity' })],
    ['the reason is not known', undefined],
  ])('names no number of days when %s', (_, b) => {
    const said = text(b, '2026-12-07T12:00:00Z', 'P0')
    expect(said).toContain('Due Dec 7, 2026. This P0 finding is past its deadline.')
    expect(said).not.toMatch(/have \d/)
  })

  it('says the date was counted again when it is later than the window', () => {
    const said = text(basis({ days: 5, later: true }), '2026-12-07T12:00:00Z', 'P0')
    expect(said).toContain('Due Dec 7, 2026. Counted again when the priority went up.')
    expect(said).not.toMatch(/\d days?,/)
  })

  it('without a class or a date says only what is known', () => {
    expect(text(undefined, '2026-12-07T12:00:00Z')).toContain(
      'Due Dec 7, 2026. This finding is past its deadline.'
    )
    expect(text(undefined, undefined)).toContain('SLA breached')
  })
})
