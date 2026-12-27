import { describe, it, expect, vi, beforeEach } from 'vitest'
import { act, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { ScanRunsTab } from '../scan-runs-tab'

// The Runs tab reads workflow runs (the table every scan trigger writes),
// paged on the server; it used to read scan sessions, which stayed empty.
const workflowRunsCalls: Array<Record<string, unknown> | undefined> = []
let runsResponse: unknown
let canReadScanRuns = true
let statsTotal = 40
let runsError: unknown
const runsMutate = vi.fn()
const statsMutate = vi.fn()

vi.mock('@/lib/api/scan-workflow-hooks', () => ({
  useScanRuns: (filters?: Record<string, unknown>) => {
    workflowRunsCalls.push(filters)
    return {
      data: runsResponse,
      isLoading: false,
      isValidating: false,
      error: runsError,
      mutate: runsMutate,
    }
  },
  useScanManagementStats: () => ({
    data: {
      scan_runs: {
        total: statsTotal,
        running: 1,
        pending: 0,
        completed: 4,
        partial: 2,
        failed: 33,
        canceled: 0,
      },
    },
    isLoading: false,
    isValidating: false,
    mutate: statsMutate,
  }),
}))
// A sensor's "Runs" link names the sensor (tenant-checked read).
vi.mock('@/lib/api/sensor-hooks', () => ({
  useSensor: (id: string | null) => ({ data: id ? { id, name: 'edge-01' } : undefined }),
}))
const exportGet = vi.fn()
vi.mock('@/lib/api/client', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api/client')>()),
  get: (...a: unknown[]) => exportGet(...a),
}))
const exportToCsvMock = vi.fn(() => true)
vi.mock('@/hooks/use-csv-export', () => ({
  exportToCsv: (...a: unknown[]) => exportToCsvMock(...(a as [])),
}))
vi.mock('../run-detail-sheet', () => ({
  RunDetailSheet: ({ runId }: { runId: string | null }) =>
    runId ? <div data-testid="run-sheet">{runId}</div> : null,
}))
vi.mock('@/lib/permissions', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/permissions')>()
  return {
    ...actual,
    Can: ({ children, fallback }: { children: React.ReactNode; fallback?: React.ReactNode }) =>
      canReadScanRuns ? <>{children}</> : <>{fallback}</>,
  }
})
// The real URL is the list state (useListParams reads and writes it).
const urlState = new Proxy({} as Record<string, string | undefined>, {
  get: (_, key) => new URLSearchParams(window.location.search).get(String(key)) ?? undefined,
  set: (_, key, value) => {
    const params = new URLSearchParams(window.location.search)
    params.set(String(key), String(value))
    window.history.replaceState(null, '', `/scans/runs?${params}`)
    return true
  },
})
const resetUrl = () => window.history.replaceState(null, '', '/scans/runs')

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const run = (over: Record<string, unknown>) => ({
  id: 'r1',
  tenant_id: 't',
  scan_workflow_id: 'p',
  scan_id: 's1',
  scan_name: 'Daily external recon',
  trigger_type: 'manual',
  triggered_by_name: 'Admin',
  status: 'failed',
  total_steps: 2,
  completed_steps: 1,
  failed_steps: 1,
  skipped_steps: 0,
  total_findings: 0,
  created_at: '2026-10-02T10:00:00Z',
  started_at: '2026-10-02T10:00:00Z',
  completed_at: '2026-10-02T10:03:12Z',
  error_message: 'no sensor online',
  ...over,
})

describe('ScanRunsTab', () => {
  beforeEach(() => {
    workflowRunsCalls.length = 0
    canReadScanRuns = true
    statsTotal = 40
    runsError = undefined
    runsMutate.mockClear()
    statsMutate.mockClear()
    resetUrl()
    runsResponse = {
      data: [
        run({}),
        run({
          id: 'r2',
          scan_id: undefined,
          status: 'running',
          failed_steps: 0,
          completed_at: undefined,
          error_message: undefined,
          total_findings: 7,
        }),
      ],
      total: 40,
      page: 1,
      per_page: 25,
      total_pages: 2,
    }
  })

  it('lists workflow runs, one page at a time, with the scan name and outcome', () => {
    render(<ScanRunsTab />)
    expect(workflowRunsCalls.at(-1)).toMatchObject({ page: 1, per_page: 25 })
    expect(workflowRunsCalls.at(-1)?.status).toBeUndefined()

    const table = screen.getByRole('table')
    expect(within(table).getByRole('link', { name: 'Daily external recon' })).toHaveAttribute(
      'href',
      '/scans/s1'
    )
    expect(within(table).getByText('Scan run')).toBeInTheDocument()
    expect(within(table).getByText('no sensor online')).toBeInTheDocument()
    expect(within(table).getByText('(1 failed)')).toBeInTheDocument()
    expect(within(table).getByText('3m 12s')).toBeInTheDocument()
    expect(within(table).getByText(/so far$/)).toBeInTheDocument()
    expect(within(table).getByText('7')).toBeInTheDocument()
  })

  it('shows five status tiles, each a filter of the list (research/244)', () => {
    render(<ScanRunsTab />)
    const strip = document.querySelector('[data-slot=metric-strip]') as HTMLElement
    const tiles = Array.from(strip.children)
    expect(tiles).toHaveLength(5)
    expect(tiles.every((t) => t.matches('button[aria-pressed]'))).toBe(true)
  })

  it('counts the failed runs, timed out included, and opens exactly those', async () => {
    render(<ScanRunsTab />)
    const strip = document.querySelector('[data-slot=metric-strip]') as HTMLElement
    const failed = within(strip).getByRole('button', { name: /Failed/ })
    expect(failed).toHaveTextContent('33')
    await userEvent.click(failed)
    expect(urlState.status).toBe('failed,timeout')
    expect(workflowRunsCalls.at(-1)).toMatchObject({ status: 'failed,timeout' })
  })

  it('counts partial runs and filters on them', async () => {
    render(<ScanRunsTab />)
    await userEvent.click(screen.getByText('Partial'))
    expect(urlState.status).toBe('partial')
  })

  it('opens the run drawer on row click', async () => {
    render(<ScanRunsTab />)
    await userEvent.click(screen.getByText('no sensor online'))
    expect(screen.getByTestId('run-sheet')).toHaveTextContent('r1')
  })

  it('passes the status filter to the API', () => {
    urlState.status = 'canceled'
    render(<ScanRunsTab />)
    expect(workflowRunsCalls.at(-1)).toMatchObject({ status: 'canceled', page: 1 })
  })

  it('keeps page, page size and sort in the URL and sends them to the API', async () => {
    urlState.page = '2'
    urlState.sort = '-total_findings'
    render(<ScanRunsTab />)
    expect(workflowRunsCalls.at(-1)).toMatchObject({
      page: 2,
      per_page: 25,
      sort: '-total_findings',
    })
    await userEvent.click(screen.getByRole('button', { name: 'Previous page' }))
    expect(urlState.page).toBeUndefined()
  })

  it('sorts on the server from a column header and returns to page 1', async () => {
    urlState.page = '2'
    render(<ScanRunsTab />)
    // One click on the header's sort button: a date column sorts newest
    // first on its first click.
    await userEvent.click(screen.getByRole('button', { name: /^Started/ }))
    expect(urlState.sort).toBe('-started_at')
    expect(urlState.page).toBeUndefined()
  })

  it('narrows to one scan from a link and clears it back to every scan', async () => {
    urlState.scan_id = 's1'
    render(<ScanRunsTab />)
    expect(workflowRunsCalls.at(-1)).toMatchObject({ scan_id: 's1', page: 1 })
    await userEvent.click(screen.getByRole('button', { name: 'Show runs of every scan' }))
    expect(urlState.scan_id).toBeUndefined()
  })

  it('narrows to one sensor from a link, names it and clears it back', async () => {
    const sensor = '11111111-1111-4111-8111-111111111111'
    urlState.sensor_id = sensor
    render(<ScanRunsTab />)
    expect(workflowRunsCalls.at(-1)).toMatchObject({ sensor_id: sensor, page: 1 })
    expect(screen.getByText('Sensor: edge-01')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Show runs of every sensor' }))
    expect(urlState.sensor_id).toBeUndefined()
  })

  it('never sends a sensor id that is not a UUID', () => {
    urlState.sensor_id = "x' OR 1=1"
    render(<ScanRunsTab />)
    expect(workflowRunsCalls.at(-1)?.sensor_id).toBeUndefined()
  })

  it('uses plain list parameters, never prefixed ones', async () => {
    render(<ScanRunsTab />)
    await userEvent.click(screen.getByText('Partial'))
    expect(window.location.search).toBe('?status=partial')
  })

  it('falls back to newest first for a stale sort link', () => {
    urlState.sort = 'status'
    render(<ScanRunsTab />)
    expect(workflowRunsCalls.at(-1)).toMatchObject({ sort: '-created_at' })
  })

  it('names a quick-scan run from the server and marks a deleted scan', () => {
    runsResponse = {
      data: [
        run({ id: 'q1', scan_id: 'adhoc', scan_name: 'Quick Scan - 20261004-101010' }),
        run({ id: 'd1', scan_id: 'gone', scan_name: undefined, error_message: undefined }),
      ],
      total: 2,
      page: 1,
      per_page: 25,
      total_pages: 1,
    }
    render(<ScanRunsTab />)
    const table = screen.getByRole('table')
    expect(
      within(table).getByRole('link', { name: 'Quick Scan - 20261004-101010' })
    ).toHaveAttribute('href', '/scans/adhoc')
    expect(within(table).getByText('Deleted scan')).toBeInTheDocument()
  })

  it('exports the list as filtered and sorted, through the same endpoint', async () => {
    urlState.status = 'failed'
    urlState.sort = '-started_at'
    exportGet.mockResolvedValue({ data: [run({})], total: 1, page: 1, per_page: 100 })
    render(<ScanRunsTab />)
    await userEvent.click(screen.getByRole('button', { name: /Export CSV/ }))
    await waitFor(() => expect(exportToCsvMock).toHaveBeenCalled())
    const url = String(exportGet.mock.calls.at(-1)?.[0])
    expect(url).toMatch(/^\/api\/v1\/scan-runs\?/)
    expect(url).toContain('status=failed')
    expect(url).toContain('sort=-started_at')
    expect(exportToCsvMock).toHaveBeenCalled()
  })

  it('filters by kind through the URL and the API', () => {
    urlState.kind = 'retest'
    render(<ScanRunsTab />)
    expect(workflowRunsCalls.at(-1)).toMatchObject({ kind: 'retest', page: 1 })
  })

  it('lists continuous coverage runs with a badge and filters them in or out', () => {
    runsResponse = {
      data: [
        run({
          id: 'c1',
          scan_id: 'cov1',
          scan_name: 'Continuous coverage: resolve.dns',
          trigger_type: 'system',
          managed_by: 'coverage',
          status: 'completed',
          error_message: undefined,
        }),
        run({ id: 'u1' }),
      ],
      total: 2,
      page: 1,
      per_page: 25,
      total_pages: 1,
    }
    render(<ScanRunsTab />)
    const badges = screen.getAllByTestId('run-managed-badge')
    expect(badges).toHaveLength(1)
    expect(badges[0]).toHaveTextContent('Continuous coverage')
    // "All kinds" asks for no kind; the default origin is people's runs.
    expect(workflowRunsCalls.at(-1)?.kind).toBeUndefined()
    expect(workflowRunsCalls.at(-1)?.origin).toBe('user')
  })

  it('lists runs started by people by default, and system runs on the toggle', async () => {
    const user = userEvent.setup()
    render(<ScanRunsTab />)
    expect(workflowRunsCalls.at(-1)).toMatchObject({ origin: 'user' })
    await user.click(screen.getByRole('button', { name: 'Origin: People' }))
    await user.click(await screen.findByRole('menuitemradio', { name: 'System' }))
    expect(new URLSearchParams(window.location.search).get('origin')).toBe('system')
    expect(workflowRunsCalls.at(-1)).toMatchObject({ origin: 'system' })
    await user.click(screen.getByRole('button', { name: 'Origin: System' }))
    await user.click(await screen.findByRole('menuitemradio', { name: 'All' }))
    // All: no origin, system runs included.
    expect(workflowRunsCalls.at(-1)?.origin).toBeUndefined()
  })

  it('asks for one kind from the kind filter, origin unchanged', () => {
    urlState.kind = 'scan'
    render(<ScanRunsTab />)
    expect(workflowRunsCalls.at(-1)).toMatchObject({ kind: 'scan', origin: 'user' })
  })

  it('sums up the hidden system runs in one line that opens them and links to coverage', async () => {
    const user = userEvent.setup()
    statsTotal = 42
    runsResponse = { data: [run({})], total: 2, page: 1, per_page: 25, total_pages: 1 }
    render(<ScanRunsTab />)
    // The summary is every run less the people's runs: no extra request.
    expect(workflowRunsCalls.every((c) => c?.per_page !== 1)).toBe(true)
    const summary = screen.getByTestId('coverage-runs-summary')
    expect(summary).toHaveTextContent('Continuous coverage has started 40 runs')
    expect(within(summary).getByRole('link', { name: 'Coverage settings' })).toHaveAttribute(
      'href',
      '/settings/scope'
    )
    await user.click(within(summary).getByRole('button', { name: 'Show system runs' }))
    expect(workflowRunsCalls.at(-1)).toMatchObject({ origin: 'system' })
    expect(screen.queryByTestId('coverage-runs-summary')).toBeNull()
  })

  it('does not say no runs started while the counters show runs', () => {
    runsResponse = { data: [], total: 0, page: 1, per_page: 25, total_pages: 0 }
    statsTotal = 3
    const { unmount } = render(<ScanRunsTab />)
    expect(screen.queryByText('No scan runs yet')).toBeNull()
    expect(screen.getByText('No runs match these filters')).toBeInTheDocument()
    unmount()
    statsTotal = 0
    render(<ScanRunsTab />)
    expect(screen.getByText('No scan runs yet')).toBeInTheDocument()
  })

  it('ignores an unknown kind in a link', () => {
    urlState.kind = 'system'
    render(<ScanRunsTab />)
    expect(workflowRunsCalls.at(-1)?.kind).toBeUndefined()
  })

  it('names a retest run and links its finding', () => {
    runsResponse = {
      data: [
        run({
          id: 'rt1',
          kind: 'retest',
          scan_id: undefined,
          scan_workflow_id: undefined,
          subject: { finding_id: 'f-9', retest_id: 'x' },
          error_message: undefined,
        }),
      ],
      total: 1,
      page: 1,
      per_page: 25,
      total_pages: 1,
    }
    render(<ScanRunsTab />)
    const table = screen.getByRole('table')
    expect(within(table).getByText('Retest')).toBeInTheDocument()
    expect(within(table).getByRole('link', { name: 'Open finding' })).toHaveAttribute(
      'href',
      '/findings/f-9'
    )
  })

  it('opens the run a link names and drops it from the URL on close', () => {
    window.history.replaceState(null, '', '/scans/runs?run=rt7')
    render(<ScanRunsTab />)
    expect(screen.getByTestId('run-sheet')).toHaveTextContent('rt7')
  })

  it('opens the run a link names when the address catches up after the first render', () => {
    // An in-app link (a retest's "View run") renders the page before the
    // address bar changes; ?run must still open its run.
    window.history.replaceState(null, '', '/scans/runs')
    render(<ScanRunsTab />)
    expect(screen.queryByTestId('run-sheet')).toBeNull()
    act(() => {
      window.history.replaceState(null, '', '/scans/runs?run=rt8')
      window.dispatchEvent(new PopStateEvent('popstate'))
    })
    expect(screen.getByTestId('run-sheet')).toHaveTextContent('rt8')
  })

  it('explains the missing permission instead of showing an empty table', () => {
    canReadScanRuns = false
    render(<ScanRunsTab />)
    expect(screen.getByText('You do not have access to the run list')).toBeInTheDocument()
    expect(screen.queryByRole('table')).not.toBeInTheDocument()
  })

  it('shows the no-access notice when the server refuses the read', () => {
    runsResponse = undefined
    runsError = { statusCode: 403, code: 'FORBIDDEN' }
    render(<ScanRunsTab />)
    expect(screen.getByText('You do not have access to the run list')).toBeInTheDocument()
    expect(screen.queryByRole('table')).not.toBeInTheDocument()
  })

  it('keeps the toolbar and offers Retry when the read fails', async () => {
    runsResponse = undefined
    runsError = { statusCode: 500 }
    render(<ScanRunsTab />)
    expect(screen.getByRole('button', { name: 'Origin: People' })).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: /retry|try again/i }))
    expect(runsMutate).toHaveBeenCalled()
  })

  it('names the view after its origin and says the count once', async () => {
    const user = userEvent.setup()
    render(<ScanRunsTab />)
    expect(screen.getByRole('heading', { name: 'Runs started by people' })).toBeInTheDocument()
    expect(document.querySelectorAll('[data-slot="list-count"]')).toHaveLength(1)
    expect(document.querySelector('[data-slot="list-count"]')).toHaveTextContent('40 runs')
    await user.click(screen.getByRole('button', { name: 'Origin: People' }))
    await user.click(await screen.findByRole('menuitemradio', { name: 'All' }))
    expect(screen.getByRole('heading', { name: 'All runs' })).toBeInTheDocument()
  })

  it('refreshes the list and its counts from the title row', async () => {
    render(<ScanRunsTab />)
    await userEvent.click(screen.getByRole('button', { name: 'Refresh' }))
    expect(runsMutate).toHaveBeenCalled()
    expect(statsMutate).toHaveBeenCalled()
  })

  it('has no search field and no query switch: the run list takes field filters only', () => {
    render(<ScanRunsTab />)
    expect(document.querySelector('[data-slot="list-search-input"]')).toBeNull()
    expect(document.querySelector('[data-slot="list-search-mode"]')).toBeNull()
  })

  it('sets the kind from Add filter and shows it as a chip that clears on its own', async () => {
    const user = userEvent.setup()
    render(<ScanRunsTab />)
    await user.click(screen.getByRole('button', { name: /add filter/i }))
    await user.click(await screen.findByRole('checkbox', { name: 'Retests' }))
    expect(urlState.kind).toBe('retest')
    await user.keyboard('{Escape}')
    const chips = screen.getByTestId('runs-filter-chips')
    expect(within(chips).getByText('Kind: Retests')).toBeInTheDocument()
    await user.click(within(chips).getByRole('button', { name: 'Remove filter Kind: Retests' }))
    expect(urlState.kind).toBeUndefined()
    expect(screen.queryByTestId('runs-filter-chips')).toBeNull()
  })

  it('shows the scan a link named as a chip, and Clear filters with two chips', async () => {
    urlState.scan_id = 's1'
    urlState.kind = 'scan'
    urlState.status = 'failed'
    render(<ScanRunsTab />)
    const chips = screen.getByTestId('runs-filter-chips')
    expect(within(chips).getByText('Scan: Daily external recon')).toBeInTheDocument()
    expect(within(chips).getByText('Kind: Scans')).toBeInTheDocument()
    await userEvent.click(within(chips).getByRole('button', { name: 'Clear filters' }))
    // The chips go; the Status select is the toolbar's own and stays.
    expect(window.location.search).toBe('?status=failed')
  })

  it('offers Clear filters on an empty filtered list, and resets every filter', async () => {
    urlState.status = 'blocked'
    urlState.origin = 'system'
    runsResponse = { data: [], total: 0, page: 1, per_page: 25, total_pages: 0 }
    render(<ScanRunsTab />)
    expect(screen.getByText('No runs match these filters')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Clear filters' }))
    expect(window.location.search).toBe('')
  })

  it('on a phone the filter sheet shows Origin and Status once, failed runs by name', async () => {
    const width = window.innerWidth
    Object.defineProperty(window, 'innerWidth', { configurable: true, value: 390 })
    try {
      urlState.status = 'failed,timeout'
      const user = userEvent.setup()
      render(<ScanRunsTab />)
      await user.click(screen.getByRole('button', { name: /^(Run filters|Filters)/ }))
      const sheet = await screen.findByRole('dialog')
      expect(within(sheet).getAllByRole('button', { name: /^Origin/ })).toHaveLength(1)
      const status = within(sheet).getAllByRole('button', { name: /^Status/ })
      expect(status).toHaveLength(1)
      expect(status[0]).toHaveTextContent('Failed or timed out')
      // The sheet's own sections hold only what the toolbar does not.
      expect(within(sheet).queryByRole('checkbox', { name: /Failed/ })).toBeNull()
      expect(within(sheet).getByRole('checkbox', { name: 'Retests' })).toBeInTheDocument()
    } finally {
      Object.defineProperty(window, 'innerWidth', { configurable: true, value: width })
    }
  })

  it('keeps every row on one line: a kind, a label and a width on every column', () => {
    render(<ScanRunsTab />)
    const table = screen.getByRole('table')
    const headers = within(table).getAllByRole('columnheader')
    expect(headers.map((h) => h.textContent?.trim())).toEqual([
      'Scan',
      'Status',
      'Tasks',
      'Findings',
      'Duration',
      'Intensity',
      'Started',
      'Triggered by',
    ])
    // No checkbox column (the run list has no bulk action) and no row menu.
    expect(within(table).queryByRole('checkbox')).toBeNull()
    // The run's message is cut to its column and whole in the hover text.
    expect(within(table).getByText('no sensor online').closest('[title]')).toHaveAttribute(
      'title',
      'no sensor online'
    )
  })
})

describe('ScanRunsTab tasks', () => {
  beforeEach(() => {
    canReadScanRuns = true
    resetUrl()
  })

  it('shows a run as tasks done of total with the counts that matter', () => {
    runsResponse = {
      data: [
        run({
          status: 'partial',
          error_message: undefined,
          task_summary: {
            total: 5,
            queued: 0,
            running: 0,
            completed: 3,
            failed: 2,
            canceled: 0,
            sensors: 2,
          },
        }),
      ],
      total: 1,
      page: 1,
      per_page: 25,
      total_pages: 1,
    }
    render(<ScanRunsTab />)
    const table = screen.getByRole('table')
    expect(within(table).getByText('3/5 tasks')).toBeInTheDocument()
    expect(within(table).getByText('2 failed')).toBeInTheDocument()
    expect(within(table).getByText('Partial')).toBeInTheDocument()
  })

  it('falls back to steps for a run without a task summary', () => {
    runsResponse = { data: [run({})], total: 1, page: 1, per_page: 25, total_pages: 1 }
    render(<ScanRunsTab />)
    expect(within(screen.getByRole('table')).getByText(/1\/2 steps/)).toBeInTheDocument()
  })
})
