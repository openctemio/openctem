import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'

type Hook = { data?: unknown; error?: unknown; isLoading: boolean; mutate: () => void }
const idle: Hook = { data: undefined, error: undefined, isLoading: false, mutate: vi.fn() }
let summary: Hook
let rest: Hook
let mttrHook: Hook | undefined
let qualityHook: Hook | undefined
let trendHook: Hook | undefined
let validationHook: Hook | undefined
const executiveSpy = vi.fn()

vi.mock('../../hooks/use-ctem-dashboard', () => ({
  useExecutiveSummary: (...a: unknown[]) => {
    executiveSpy(...a)
    return summary
  },
  useMttrAnalytics: () => mttrHook ?? rest,
  useDataQuality: () => qualityHook ?? rest,
  useRiskTrend: () => trendHook ?? rest,
  useValidationCoverage: () => validationHook ?? rest,
}))
vi.mock('../program-metrics-section', () => ({ ProgramMetricsSection: () => null }))
vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn() }) }))
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => ({ currentTenant: { id: 't1' } }) }))
vi.mock('@/lib/permissions', () => ({
  usePermissions: () => ({ can: () => true }),
  Permission: { DashboardRead: 'dashboard:read' },
}))

import { ProgramHealthView } from '../program-health-view'

describe('ProgramHealthView', () => {
  beforeEach(() => {
    executiveSpy.mockClear()
    summary = { ...idle }
    rest = { ...idle }
    mttrHook = undefined
    qualityHook = undefined
    trendHook = undefined
    validationHook = undefined
  })

  it('sends the selected period (default 90 days) to the executive summary', () => {
    render(<ProgramHealthView />)
    expect(executiveSpy).toHaveBeenCalledWith('t1', 90)
  })

  it('shows the error state with retry when every source failed, not "no data yet"', () => {
    summary = { ...idle, error: new Error('boom') }
    rest = { ...idle, error: new Error('boom') }
    render(<ProgramHealthView />)
    expect(screen.getByRole('alert')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /retry/i })).toBeInTheDocument()
    expect(screen.queryByText(/no program data yet/i)).toBeNull()
  })

  it('nothing validated yet is not measured, with the reason, and never 0%', () => {
    summary = { ...idle, data }
    validationHook = { ...idle, data: { downgrade_validated: 0, downgrade_pct: 0 } }
    render(<ProgramHealthView />)
    const reason = screen.getByText('No finding was validated yet')
    const tile = reason.closest('[data-state="not-measured"]')
    expect(tile).toHaveTextContent('Not measured')
    expect(tile).not.toHaveTextContent('0%')
  })

  it('an organization without findings has no trend and no re-open rate', () => {
    summary = {
      ...idle,
      data: {
        p0_open: 0,
        p0_resolved_period: 0,
        findings_total: 0,
        findings_resolved_period: 0,
        findings_new_period: 0,
        open_change: 0,
        sla_compliance_pct: null,
        regression_count: 0,
        regression_rate_pct: null,
      },
    }
    qualityHook = { ...idle, data: { asset_ownership_pct: null, total_assets: 0 } }
    render(<ProgramHealthView />)
    expect(screen.queryByText('No change in open findings')).toBeNull()
    expect(screen.queryByText('0%')).toBeNull()
    expect(screen.queryByText('Off track')).toBeNull()
    expect(screen.getAllByText('Not measured').length).toBeGreaterThan(1)
  })

  it('does not print the internal provenance lines', () => {
    summary = {
      ...idle,
      data: {
        p0_open: 1,
        p0_resolved_period: 3,
        findings_total: 10,
        findings_resolved_period: 3,
        sla_compliance_pct: 80,
        regression_count: 0,
        regression_rate_pct: 5,
      },
    }
    render(<ProgramHealthView />)
    expect(screen.getByText('Highest priority (P0) fixed within target')).toBeInTheDocument()
    expect(screen.queryByText(/executive-summary/)).toBeNull()
    expect(screen.queryByText(/^(From|Source):/)).toBeNull()
  })

  const data = {
    p0_open: 1,
    p0_resolved_period: 6,
    findings_total: 40,
    findings_resolved_period: 9,
    sla_compliance_pct: 60,
    sla_breached: 12,
    regression_count: 2,
    regression_rate_pct: 5,
  }

  it('answers one question first: the one big number, the counts and the target', () => {
    summary = { ...idle, data }
    qualityHook = { ...idle, data: { asset_ownership_pct: 40 } }
    mttrHook = { ...idle, data: { by_priority_class: { P0: 24 * 20 } } }
    const { container } = render(<ProgramHealthView />)
    const answer = container.querySelector('[data-slot="overview-answer"]') as HTMLElement
    expect(answer.querySelector('[data-slot="overview-answer-value"]')?.textContent).toBe('86%')
    expect(answer.textContent).toContain('6 of 7 P0 findings were fixed in the last 90 days.')
    expect(answer.textContent).toContain('more than 90%')
    // The only text-4xl on the page.
    expect(container.querySelectorAll('.text-4xl')).toHaveLength(1)
  })

  it('says not measured with the reason when no P0 finding exists', () => {
    summary = { ...idle, data: { ...data, p0_open: 0, p0_resolved_period: 0 } }
    const { container } = render(<ProgramHealthView />)
    const answer = container.querySelector('[data-slot="overview-answer"]') as HTMLElement
    expect(answer.getAttribute('data-state')).toBe('not-measured')
    expect(answer.textContent).toContain('Not measured')
    expect(answer.textContent).toContain('nothing to divide')
    expect(answer.querySelector('.text-4xl')).toBeNull()
  })

  it('lists where to act as links to existing filtered lists, worst first', () => {
    summary = { ...idle, data: { ...data, p0_open: 5, p0_resolved_period: 1 } }
    qualityHook = { ...idle, data: { asset_ownership_pct: 40 } }
    mttrHook = { ...idle, data: { by_priority_class: { P0: 24 * 20 } } }
    const { container } = render(<ProgramHealthView />)
    const rows = Array.from(
      container.querySelectorAll('[data-slot="overview-act-row"]')
    ) as HTMLAnchorElement[]
    const hrefs = rows.map((r) => r.getAttribute('href'))
    expect(rows.length).toBeLessThanOrEqual(5)
    expect(hrefs).toContain('/findings?state=open&priority_class=P0')
    expect(hrefs).toContain('/findings?state=open&sla_status=overdue,exceeded&informational=false')
    expect(hrefs).toContain('/assets/attention/no-owner')
    expect(screen.getAllByText('Off track').length).toBeGreaterThan(0)
  })

  it('renders one strip of at most five tiles, each a link or not measured', () => {
    summary = { ...idle, data }
    qualityHook = { ...idle, data: { asset_ownership_pct: 40 } }
    mttrHook = { ...idle, data: { by_priority_class: { P0: 24 * 3 } } }
    const { container } = render(<ProgramHealthView />)
    const strips = container.querySelectorAll('[data-slot="metric-strip"]')
    expect(strips).toHaveLength(1)
    const tiles = Array.from(strips[0].querySelectorAll('[data-slot="metric-tile"]'))
    expect(tiles.length).toBeLessThanOrEqual(5)
    for (const tile of tiles) {
      const linked = tile.tagName === 'A' && !!tile.getAttribute('href')
      const unmeasured = tile.getAttribute('data-state') === 'not-measured'
      expect(linked || unmeasured).toBe(true)
    }
    // Validation has no data in this fixture: its tile is not measured, not a link.
    expect(
      container.querySelector('[data-slot="metric-tile"][data-state="not-measured"]')
    ).toBeTruthy()
  })

  it('has no card per metric and no status pill on tiles', () => {
    summary = { ...idle, data }
    const { container } = render(<ProgramHealthView />)
    expect(container.querySelectorAll('[data-slot="card"]')).toHaveLength(0)
    expect(screen.queryByText('On track')).toBeNull()
  })

  it('reads a fall in open findings as words, never "-922 open"', () => {
    summary = { ...idle, data: { ...data, findings_total: 100, open_change: -922 } }
    trendHook = {
      ...idle,
      data: [
        { date: '2026-09-22', findings_open: 1022 },
        { date: '2026-12-06', findings_open: 100 },
      ],
    }
    render(<ProgramHealthView />)
    expect(screen.queryByText(/-922 open/)).toBeNull()
    const hint = screen.getByText(/^fewer than at the start\. Target:/)
    expect(hint.closest('[data-slot="metric-value"]')?.firstElementChild?.textContent).toBe('922')
  })

  it('takes the change from the summary, never from days counted with an older rule', () => {
    // The first stored day counted 7 by the old rule; 1 more is open today.
    summary = { ...idle, data: { ...data, findings_total: 4, open_change: 1 } }
    trendHook = {
      ...idle,
      data: [
        { date: '2026-12-01', findings_open: 7 },
        { date: '2026-12-02', findings_open: 4, open_rule_changed: true },
      ],
    }
    render(<ProgramHealthView />)
    expect(screen.getAllByText(/1 more open than at the start/).length).toBeGreaterThan(0)
    expect(screen.queryByText(/fewer open than at the start/)).toBeNull()
    // The day of the change is said under the chart.
    expect(
      screen.getByText(/Counted differently from .*Earlier days keep their count/)
    ).toBeTruthy()
  })

  it('says from when the change is complete, only when the period began earlier', () => {
    summary = { ...idle, data: { ...data, findings_total: 4, open_change: 1 } }
    const { unmount } = render(<ProgramHealthView />)
    expect(screen.queryByText(/Complete from/)).toBeNull()
    unmount()
    summary = {
      ...idle,
      data: {
        ...data,
        findings_total: 4,
        open_change: 1,
        open_change_known_since: '2026-12-26T12:00:00Z',
      },
    }
    render(<ProgramHealthView />)
    expect(screen.getByText(/Complete from Dec 26, 2026/)).toBeInTheDocument()
  })

  it('shows the trend as a number with its meaning beside it, never a sentence as the figure', () => {
    summary = { ...idle, data: { ...data, open_change: 36 } }
    render(<ProgramHealthView />)
    const hint = screen.getByText(/^more than at the start\. Target:/)
    expect(hint).toHaveAttribute('data-slot', 'metric-hint')
    expect(hint.closest('[data-slot="metric-value"]')?.firstElementChild?.textContent).toBe('36')
  })

  it('claims no change when the summary has none', () => {
    summary = { ...idle, data: { ...data, findings_total: 4, open_change: null } }
    trendHook = {
      ...idle,
      data: [
        { date: '2026-12-01', findings_open: 7 },
        { date: '2026-12-02', findings_open: 4 },
      ],
    }
    render(<ProgramHealthView />)
    expect(screen.queryByText(/than at the start/)).toBeNull()
    expect(screen.queryByText(/Counted differently/)).toBeNull()
  })
})
