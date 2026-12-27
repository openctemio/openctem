import { render, screen, waitFor, within } from '@testing-library/react'
import { SWRConfig } from 'swr'
import { beforeEach, describe, expect, it, vi } from 'vitest'

// What the server answers, by path. A path without an answer fails the read.
const server = vi.hoisted(() => ({
  answers: {} as Record<string, unknown>,
  asked: [] as string[],
  denied: [] as string[],
}))
vi.mock('@/lib/api/client', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/client')>()),
  get: async (url: string) => {
    server.asked.push(url)
    const { pathname, searchParams } = new URL(url, 'http://localhost')
    const key = pathname.endsWith('/branches')
      ? searchParams.get('exact_name')
        ? 'default'
        : (searchParams.get('scan_status') ?? 'branches')
      : pathname.replace('/api/v1/', '')
    if (!(key in server.answers)) throw new Error(`no answer: ${key}`)
    return server.answers[key]
  },
}))
vi.mock('@/context/tenant-provider', async (orig) => ({
  ...(await orig<typeof import('@/context/tenant-provider')>()),
  useTenant: () => ({ currentTenant: { id: 't1' } }),
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: (p: string) => !server.denied.includes(p) }),
}))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
  usePathname: () => '/assets/r1',
}))

import type { RiskScan } from '@/features/shared/lib/risk-scan'
import { Permission } from '@/lib/permissions'
import { RepositoryOverview } from './repository-overview'

const finding = (over: Record<string, unknown> = {}) => ({
  id: 'f1',
  title: 'Weak hash',
  message: 'Weak hash',
  severity: 'high',
  status: 'new',
  sla_status: 'on_track',
  created_at: '2026-01-01T00:00:00Z',
  ...over,
})
const branch = (over: Record<string, unknown> = {}) => ({
  id: 'b1',
  name: 'main',
  is_default: true,
  scan_status: 'passed',
  last_scanned_at: '2026-12-01T00:00:00Z',
  findings_total: 10,
  findings_critical: 1,
  findings_high: 2,
  findings_medium: 3,
  findings_low: 4,
  ...over,
})
const page = (data: unknown[], total = data.length) => ({ data, total, page: 1, per_page: 1 })
const stats = (open: number, sev: Record<string, number>, pastDue = 0, dueSoon = 0) => ({
  total: open,
  by_severity: sev,
  by_status: {},
  by_source: {},
  open_count: open,
  resolved_count: 0,
  open_by_severity: sev,
  sla: { past_due: pastDue, due_soon: dueSoon, on_track: 0 },
})

function show(
  over: {
    defaultBranch?: string
    branchesEnabled?: boolean
    riskScore?: number
    riskScan?: RiskScan
  } = {}
) {
  return render(
    <SWRConfig
      value={{ provider: () => new Map(), dedupingInterval: 0, shouldRetryOnError: false }}
    >
      <RepositoryOverview
        id="r1"
        name="group/app"
        riskScore={over.riskScore ?? 12}
        riskScan={over.riskScan ?? { kind: 'unknown' }}
        defaultBranch={'defaultBranch' in over ? over.defaultBranch : 'main'}
        branchesEnabled={over.branchesEnabled ?? true}
        onOpenBranches={() => {}}
      />
    </SWRConfig>
  )
}
const tile = async (label: string) =>
  (await screen.findByText(label)).closest<HTMLElement>('[data-slot="metric-tile"]')!

beforeEach(() => {
  server.asked = []
  server.denied = []
  server.answers = {
    'findings/stats': stats(203, { critical: 45, high: 60, medium: 50, low: 40, info: 8 }, 31, 7),
    findings: page([finding()], 105),
    default: page([branch()]),
    branches: page([branch()], 120),
    passed: page([branch()], 70),
    'components/summary': { packages: 340, vulnerable_packages: 12 },
    'assets/r1/changes': { items: [], next_cursor: '' },
  }
})

describe('repository overview', () => {
  it('shows the counts of the whole repository, not of the rows it loaded (R1)', async () => {
    show()
    expect(await within(await tile('Critical and high')).findByText('105')).toBeInTheDocument()
    expect((await tile('Critical and high')).textContent).toContain('203 open findings')
    expect((await tile('SLA overdue')).textContent).toContain('31')
    expect((await tile('SLA overdue')).textContent).toContain('7 due soon')
  })

  it('never reads "No open risk" for a repository no scan reached', async () => {
    show({ riskScore: 0, riskScan: { kind: 'never' } })
    expect((await tile('Risk score')).textContent).toContain('Not scanned yet')
    expect(screen.queryByText('No open risk')).not.toBeInTheDocument()
  })

  it('opens the list each figure counts, out of scope included (R2)', async () => {
    show()
    await within(await tile('Critical and high')).findByText('105')
    const href = (el: HTMLElement) => new URL(el.closest('a')!.href)
    const crit = href(await tile('Critical and high'))
    expect(crit.pathname).toBe('/findings')
    expect(Object.fromEntries(crit.searchParams)).toEqual({
      asset_id: 'r1',
      state: 'open',
      severity: 'critical,high',
      out_of_scope: 'include',
    })
    expect(href(await tile('SLA overdue')).searchParams.get('sla_status')).toBe('overdue,exceeded')
    const asked = server.asked.find((u) => u.includes('/findings/stats'))!
    expect(new URL(asked, 'http://localhost').searchParams.get('out_of_scope')).toBe('include')
    expect(new URL(asked, 'http://localhost').searchParams.get('asset_id')).toBe('r1')
  })

  it('asks the server for the open critical and high findings (R3)', async () => {
    show()
    expect(await screen.findByText('Weak hash')).toBeInTheDocument()
    const asked = server.asked.find((u) => u.includes('/findings?'))!
    const q = new URL(asked, 'http://localhost').searchParams
    expect([q.get('severity'), q.get('state'), q.get('per_page')]).toEqual([
      'critical,high',
      'open',
      '5',
    ])
  })

  it('says there are none only when the default branch was scanned (R3)', async () => {
    server.answers.findings = page([])
    show()
    expect(await screen.findByText('No critical or high severity findings')).toBeInTheDocument()
  })

  it('does not read as clean when only another branch was scanned (R3)', async () => {
    server.answers.findings = page([])
    server.answers.default = page([branch({ scan_status: 'not_scanned', findings_total: 0 })])
    show()
    expect((await screen.findAllByText('main has not been scanned yet.')).length).toBeGreaterThan(0)
    expect(screen.queryByText('No critical or high severity findings')).toBeNull()
  })

  it('does not read as clean without a known default branch (R3)', async () => {
    server.answers.findings = page([])
    show({ defaultBranch: undefined })
    expect((await screen.findAllByText('Default branch not known')).length).toBeGreaterThan(0)
    expect(screen.queryByText('No critical or high severity findings')).toBeNull()
  })

  it('says when the default branch could not be read, and calls nothing clean (R3, R10)', async () => {
    server.answers.findings = page([])
    delete server.answers.default
    show()
    await waitFor(() => expect(screen.getAllByText('main could not be read.')).toHaveLength(2))
    expect(screen.queryByText('No critical or high severity findings')).toBeNull()
  })

  it('waits for the default branch before it says anything about it (R3, R10)', async () => {
    server.answers.findings = page([])
    server.answers.default = new Promise(() => {})
    show()
    await within(await tile('Critical and high')).findByText('105')
    await waitFor(() => expect(server.asked.some((u) => u.includes('exact_name'))).toBe(true))
    expect(screen.queryByText(/No open critical or high severity findings are recorded/)).toBeNull()
    expect(screen.queryByText('No critical or high severity findings')).toBeNull()
    expect(screen.queryByText(/main has not been/)).toBeNull()
  })

  it('names the branch its counts belong to, apart from the total (R4)', async () => {
    server.answers['findings/stats'] = stats(13, { critical: 1, high: 2, medium: 3, low: 7 })
    show()
    const card = (await screen.findByText('Default branch')).closest<HTMLElement>(
      '[data-slot="card"]'
    )!
    expect(await within(card).findByText('main')).toBeInTheDocument()
    expect(card.textContent).toContain('10 open')
    expect((await tile('Critical and high')).textContent).toContain('13 open findings')
  })

  it('shows the total of a repository without a branch and no branch figure (R4)', async () => {
    server.answers['findings/stats'] = stats(3, { low: 3 })
    server.answers.default = page([])
    server.answers.branches = page([])
    server.answers.passed = page([])
    show({ defaultBranch: undefined })
    expect((await tile('Critical and high')).textContent).toContain('3 open findings')
    expect((await tile('Branches')).textContent).toContain('Not known')
  })

  it('shows no count for a default branch that was never scanned (R5)', async () => {
    server.answers.default = page([branch({ scan_status: 'not_scanned', findings_total: 0 })])
    show()
    const card = (await screen.findByText('Default branch')).closest<HTMLElement>(
      '[data-slot="card"]'
    )!
    expect(await within(card).findByText('Not known')).toBeInTheDocument()
    expect(card.textContent).not.toContain('0 open')
  })

  it('agrees with itself: tile, card and legend name every finding (R1, R4)', async () => {
    const sev = { critical: 2, high: 17, medium: 22, low: 3, info: 1 }
    server.answers['findings/stats'] = stats(45, sev)
    server.answers.default = page([
      branch({
        findings_total: 45,
        findings_critical: 2,
        findings_high: 17,
        findings_medium: 22,
        findings_low: 3,
      }),
    ])
    show()
    expect(await within(await tile('Critical and high')).findByText('19')).toBeInTheDocument()
    expect((await tile('Critical and high')).textContent).toContain('45 open findings')
    const card = (await screen.findByText('Default branch')).closest<HTMLElement>(
      '[data-slot="card"]'
    )!
    expect(within(card).getByText('45 open')).toBeInTheDocument()
    for (const text of ['Critical2', 'High17', 'Medium22', 'Low3', 'Informational1']) {
      expect(card.textContent).toContain(text)
    }
  })

  it('asks for the default branch by its whole name', async () => {
    show()
    await screen.findByText('Default branch')
    const asked = server.asked.find((u) => u.includes('exact_name'))!
    expect(new URL(asked, 'http://localhost').searchParams.get('exact_name')).toBe('main')
    expect(server.asked.some((u) => /[?&]name=/.test(u))).toBe(false)
  })

  it('counts every branch and every passed branch (R6)', async () => {
    show()
    expect(await within(await tile('Branches')).findByText('120')).toBeInTheDocument()
    expect((await tile('Branches')).textContent).toContain('70 passed')
  })

  it('shows the packages in use and the vulnerable ones (R7)', async () => {
    show()
    await waitFor(async () =>
      expect((await tile('Components')).textContent).toContain('34012 vulnerable')
    )
  })

  it('says a missing package list is not known (R7)', async () => {
    server.answers['components/summary'] = { packages: 0, vulnerable_packages: 0 }
    show()
    await waitFor(async () => expect((await tile('Components')).textContent).toContain('Not known'))
  })

  it('leaves components out without the right to see them, and does not ask (R7)', async () => {
    server.denied = [Permission.ComponentsRead]
    show()
    await within(await tile('Critical and high')).findByText('105')
    expect(screen.queryByText('Components')).toBeNull()
    expect(server.asked.some((u) => u.includes('/components'))).toBe(false)
  })

  it('shows the recorded change, never a finding, as activity (R8)', async () => {
    server.answers['assets/r1/changes'] = {
      items: [
        {
          id: 'c1',
          asset_id: 'r1',
          at: '2026-12-24T10:00:00Z',
          attribute: 'default_branch',
          old_value: 'master',
          new_value: 'main',
          source: { kind: 'integration', name: 'GitLab', run: '' },
          reason: 'newer_observation',
          flap_count: 1,
        },
      ],
      next_cursor: '',
    }
    show()
    const card = (await screen.findByText('Latest change')).closest<HTMLElement>(
      '[data-slot="activity-trigger"]'
    )!
    expect(await within(card).findByText(/Default branch: main/)).toBeInTheDocument()
    expect(card.textContent).not.toContain('Weak hash')
  })

  it('says so when no change was recorded (R8)', async () => {
    show()
    expect(await screen.findByText('No changes yet')).toBeInTheDocument()
  })

  it('shows neither 0 nor "Not known" for figures it could not read (R10)', async () => {
    delete server.answers['findings/stats']
    delete server.answers['components/summary']
    show()
    expect(await screen.findByText('Weak hash')).toBeInTheDocument()
    for (const label of ['Critical and high', 'SLA overdue', 'Components']) {
      const text = (await tile(label)).textContent!.replace(label, '')
      expect(text).not.toMatch(/0|Not known/)
      expect(text).toContain('—')
    }
  })
})
