import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, within, fireEvent } from '@testing-library/react'

type Hook = { data?: unknown; error?: unknown; isLoading: boolean; mutate: () => void }
const idle: Hook = { data: undefined, error: undefined, isLoading: false, mutate: vi.fn() }
let summary: Hook
let mttr: Hook
let process: Hook
const executiveSpy = vi.fn()

vi.mock('@/features/dashboard/hooks/use-ctem-dashboard', () => ({
  MTTR_WINDOW_DAYS: 90,
  useExecutiveSummary: (...a: unknown[]) => {
    executiveSpy(...a)
    return summary
  },
  useMttrAnalytics: () => mttr,
  useProcessMetrics: () => process,
}))
vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn() }) }))
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => ({ currentTenant: { id: 't1' } }) }))
vi.mock('@/components/layout', () => ({
  Main: ({ children }: { children: React.ReactNode }) => <main>{children}</main>,
}))

import ExecutiveSummaryPage from '../page'

const baseSummary = {
  risk_score_current: 40,
  risk_score_change: 0,
  p0_open: 1,
  p0_resolved_period: 0,
  p1_open: 2,
  p1_resolved_period: 0,
  sla_compliance_pct: 90,
  sla_breached: 1,
  mttr_critical_hours: 10,
  mttr_critical_median_hours: 8,
  mttr_critical_sample: 6,
  mttr_high_hours: 20,
  crown_jewels_at_risk: 0,
  findings_total: 20,
  findings_resolved_period: 4,
  top_risks: [],
}

describe('ExecutiveSummaryPage', () => {
  beforeEach(() => {
    executiveSpy.mockClear()
    summary = { ...idle, data: baseSummary }
    mttr = { ...idle }
    process = { ...idle }
  })

  it('sends the selected period (default 30 days) to the summary', () => {
    render(<ExecutiveSummaryPage />)
    expect(executiveSpy).toHaveBeenCalledWith('t1', 30)
  })

  it('says how many findings were lowered to informational, only when some were', () => {
    const { unmount } = render(<ExecutiveSummaryPage />)
    expect(screen.queryByText(/lowered to informational/)).not.toBeInTheDocument()
    unmount()
    summary = { ...idle, data: { ...baseSummary, lowered_to_informational: 1 } }
    render(<ExecutiveSummaryPage />)
    expect(screen.getByText('1 finding lowered to informational in the period')).toBeInTheDocument()
  })

  it('says not measured when no asset is marked as a crown jewel', () => {
    summary = { ...idle, data: { ...baseSummary, crown_jewels_designated: 0 } }
    render(<ExecutiveSummaryPage />)
    const tile = screen.getByText('No asset is marked as a crown jewel').closest('a')
    expect(tile?.textContent).toContain('Not measured')
  })

  it('counts crown jewels with open findings out of the marked ones', () => {
    summary = {
      ...idle,
      data: { ...baseSummary, crown_jewels_at_risk: 2, crown_jewels_designated: 5 },
    }
    render(<ExecutiveSummaryPage />)
    expect(screen.getByText('Of 5 marked as crown jewels')).toBeInTheDocument()
  })

  it('says not measured, never 0, when nothing was scanned or assigned', () => {
    summary = {
      ...idle,
      data: { ...baseSummary, risk_score_current: null, risk_score_change: null },
    }
    process = {
      ...idle,
      data: {
        approval_avg_hours: null,
        approval_count: 0,
        stale_assets: 0,
        stale_assets_pct: null,
        findings_without_owner: 0,
        avg_time_to_assign_hours: null,
      },
    }
    render(<ExecutiveSummaryPage />)
    expect(screen.getByText('No asset was scanned yet')).toBeInTheDocument()
    expect(screen.getByText('No assets you can see yet')).toBeInTheDocument()
    expect(screen.getByText('No finding was assigned yet')).toBeInTheDocument()
    expect(screen.queryByText(/0\.0|0m|0% of/)).toBeNull()
  })

  it('labels the fixed-window sections', () => {
    process = {
      ...idle,
      data: {
        approval_avg_hours: 1,
        approval_count: 2,
        stale_assets: 3,
        stale_assets_pct: 4,
        findings_without_owner: 5,
        avg_time_to_assign_hours: 6,
      },
    }
    render(<ExecutiveSummaryPage />)
    expect(screen.getByText('Last 90 days')).toBeInTheDocument()
  })

  it('lists every severity in the by-severity card and sorts priorities P0 to P3', () => {
    mttr = {
      ...idle,
      data: {
        by_severity: { critical: 30, high: 40 },
        by_priority_class: { P3: 4, P0: 1, P2: 3, P1: 2 },
        overall_hours: 35,
        sample_size: 9,
      },
    }
    render(<ExecutiveSummaryPage />)
    const card = screen
      .getByText('Average time to fix by severity')
      .closest('[data-slot="card"], div.rounded-xl, div')!
    const sev = card.parentElement!.parentElement!
    expect(sev.textContent).toMatch(/critical/i)
    const prio = screen.getByText('Average time to fix by priority').closest('div')!.parentElement!
      .parentElement!
    const order = within(prio)
      .getAllByText(/^P[0-3]$/)
      .map((e) => e.textContent)
    expect(order).toEqual(['P0', 'P1', 'P2', 'P3'])
  })

  it('keys top risks by finding so a shared title does not collide', () => {
    const risk = (id: string) => ({
      title: 'CVE-1',
      severity: 'high',
      priority_class: 'P1',
      asset_name: 'a',
      is_in_kev: false,
      finding_id: id,
    })
    summary = { ...idle, data: { ...baseSummary, top_risks: [risk('f1'), risk('f2')] } }
    const spy = vi.spyOn(console, 'error')
    render(<ExecutiveSummaryPage />)
    expect(screen.getAllByText('CVE-1')).toHaveLength(2)
    expect(spy.mock.calls.flat().join(' ')).not.toMatch(/same key/)
    spy.mockRestore()
  })

  it('shows the error state with retry when the summary failed', () => {
    summary = { ...idle, error: new Error('x') }
    render(<ExecutiveSummaryPage />)
    expect(screen.getAllByRole('alert').length).toBeGreaterThan(0)
  })

  it('shows a failed headline read as an error with Retry, not as zeros', () => {
    const retry = vi.fn()
    summary = { ...idle, error: new Error('boom: upstream timeout'), mutate: retry }
    render(<ExecutiveSummaryPage />)
    expect(screen.getByText(/Couldn't load headline figures/i)).toBeInTheDocument()
    expect(screen.getByText(/Report this problem/i)).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: /retry/i }))
    expect(retry).toHaveBeenCalledTimes(1)
  })

  it('shows a failed process-health read as an error with Retry', () => {
    const retry = vi.fn()
    process = { ...idle, error: new Error('boom: upstream timeout'), mutate: retry }
    render(<ExecutiveSummaryPage />)
    expect(screen.getByText(/Couldn't load process health/i)).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: /retry/i }))
    expect(retry).toHaveBeenCalledTimes(1)
  })
})
