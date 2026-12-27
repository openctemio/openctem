import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, within } from '@testing-library/react'

import type { ScanConfig, ScanLastRun } from '@/lib/api/scan-types'
import { ScanConfigDetailSheet } from '../scan-config-detail-sheet'

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn() }),
  usePathname: () => '/scans',
  useSearchParams: () => new URLSearchParams(),
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1' } }),
}))

const STARTED = '2026-09-01T08:00:00Z'
const scan = (run: Partial<ScanLastRun> | null) =>
  ({
    id: 's1',
    name: 'Nightly check of every internet-facing address of the northern region',
    scan_type: 'single',
    schedule_type: 'daily',
    schedule_timezone: 'UTC',
    status: 'active',
    total_runs: run ? 1 : 0,
    successful_runs: 0,
    failed_runs: 0,
    created_at: '2026-08-01T10:00:00Z',
    updated_at: '2026-08-01T10:00:00Z',
    last_run_at: run ? STARTED : undefined,
    last_run: run ? { id: 'r1', created_at: STARTED, started_at: STARTED, ...run } : undefined,
  }) as unknown as ScanConfig

function open(run: Partial<ScanLastRun> | null) {
  render(<ScanConfigDetailSheet config={scan(run)} onOpenChange={vi.fn()} onDelete={vi.fn()} />)
  const header = document.querySelector<HTMLElement>('[data-slot="detail-header"]')!
  return { header, row: screen.getByRole('region', { name: 'Latest run' }) }
}

describe('the latest run in the scan panel', () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['Date'], now: new Date('2026-09-01T12:00:00Z') })
  })
  afterEach(() => vi.useRealTimers())

  const states: [string, Partial<ScanLastRun> | null, string, boolean][] = [
    ['running', { status: 'running', progress: 40 }, 'Running40%started about 4 hours ago', true],
    ['done', { status: 'completed' }, 'Completed', true],
    ['partly done', { status: 'partial' }, 'Partial', true],
    ['failed', { status: 'failed' }, 'Failed', true],
    ['blocked', { status: 'blocked' }, 'Blocked', true],
    ['canceled', { status: 'canceled' }, 'Canceled', true],
    ['never run', null, 'Has not run yet', false],
  ]
  it.each(states)('%s: the row says it, the header does not', (_, run, words, link) => {
    const { header, row } = open(run)
    expect(row).toHaveTextContent(words)
    expect(header.querySelector('time')).toBeNull()
    expect(header).not.toHaveTextContent(/%|ago|Running|Completed|Partial|Failed|Blocked|Canceled/)
    const runLink = within(row).queryByRole('link', { name: 'Open run' })
    if (link) expect(runLink).toHaveAttribute('href', '/scans/runs?run=r1')
    else expect(runLink).toBeNull()
    if (run && run.status !== 'running') expect(row).toHaveTextContent(/Sep 1/)
  })

  it('draws the progress as a bar with a name, and announces nothing', () => {
    const { row } = open({ status: 'running', progress: 40 })
    const bar = within(row).getByRole('progressbar', { name: 'Progress of the latest run' })
    expect(bar).toHaveAttribute('aria-valuenow', '40')
    expect(row.querySelector('[aria-live], [role="status"]')).toBeNull()
  })

  it('shows the state without a bar or a number when the progress is not known', () => {
    const { row } = open({ status: 'running' })
    expect(row).toHaveTextContent('Running')
    expect(within(row).queryByRole('progressbar')).toBeNull()
    expect(row).not.toHaveTextContent('%')
  })

  it.each([
    [2, 1, 1, 'Not yet', 'Shown after 3 finished runs'],
    [4, 3, 1, '75%', 'Partly done runs count as successful'],
    [0, 0, 0, 'No runs', null],
  ])('says why there is no success rate (%i runs)', (total, ok, failed, value, caption) => {
    const config = { ...scan(null), total_runs: total, successful_runs: ok, failed_runs: failed }
    render(<ScanConfigDetailSheet config={config} onOpenChange={vi.fn()} onDelete={vi.fn()} />)
    const numbers = screen.getByLabelText('Key numbers')
    expect(numbers).toHaveTextContent(`Success rate${value}${caption ?? ''}`)
    if (total > 0) expect(screen.queryByText('No runs')).toBeNull()
    if (!caption) expect(numbers).not.toHaveTextContent('Shown after')
  })

  it('says each fact once: no schedule under the rate, no last run in the timeline', () => {
    const { header } = open({ status: 'completed' })
    expect(header).toHaveTextContent('Schedule on')
    expect(screen.getAllByText('Schedule on')).toHaveLength(1)
    expect(screen.queryByText('Last run')).toBeNull()
    expect(screen.getAllByText('Latest run')).toHaveLength(1)
    expect(screen.getByText('Created')).toBeInTheDocument()
  })
})
