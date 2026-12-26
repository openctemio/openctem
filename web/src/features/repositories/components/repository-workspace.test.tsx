import { act, render as mount, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { ReactElement } from 'react'
import { SWRConfig } from 'swr'
import { beforeEach, describe, expect, it, vi } from 'vitest'

const state = vi.hoisted(() => ({
  repository: {} as Record<string, unknown>,
  status: 'active',
  branches: [] as Record<string, unknown>[],
  /** Branches the server has beyond the ones it listed. */
  unlisted: [] as Record<string, unknown>[],
  search: '',
  denied: [] as string[],
  findingsError: undefined as Error | undefined,
}))
const findingsApi = vi.hoisted(() => vi.fn())
const api = vi.hoisted(() => ({
  get: vi.fn(),
  post: vi.fn(),
  put: vi.fn(),
  patch: vi.fn(),
  del: vi.fn(),
}))
vi.mock('@/lib/api/client', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/client')>()),
  ...api,
}))
vi.mock('@/context/tenant-provider', async (orig) => ({
  ...(await orig<typeof import('@/context/tenant-provider')>()),
  useTenant: () => ({ currentTenant: { id: 't1' } }),
}))
const setAssetsStatus = vi.hoisted(() => vi.fn())
vi.mock('@/features/assets/api/triage-api', async (orig) => ({
  ...(await orig<typeof import('@/features/assets/api/triage-api')>()),
  setAssetsStatus,
}))

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  useSearchParams: () => new URLSearchParams(state.search),
  usePathname: () => '/assets/r1',
}))

vi.mock('@/features/repositories', async (orig) => {
  const actual = await orig<typeof import('@/features/repositories')>()
  return {
    ...actual,
    useRepository: () => ({
      data: {
        id: 'r1',
        name: 'gitlab.example.com/group/app',
        type: 'repository',
        criticality: 'medium',
        status: state.status,
        scope: 'internal',
        exposure: 'private',
        risk_score: 0,
        finding_count: 203,
        first_seen: '2026-01-01T00:00:00Z',
        last_seen: '2026-01-01T00:00:00Z',
        created_at: '2026-01-01T00:00:00Z',
        updated_at: '2026-01-01T00:00:00Z',
        repository: {
          asset_id: 'r1',
          full_name: 'gitlab.example.com/group/app',
          web_url: 'https://gitlab.example.com/group/app',
          ...state.repository,
        },
      },
      error: undefined,
      isLoading: false,
      mutate: vi.fn(),
    }),
  }
})

// One finding loaded, 203 in total.
vi.mock('@/features/findings/api/use-findings-api', () => ({
  useFindingsApi: (filters: unknown, config?: unknown) => {
    findingsApi(filters, config)
    if ((config as { enabled?: boolean } | undefined)?.enabled === false) return {}
    if (state.findingsError) return { error: state.findingsError, mutate: vi.fn() }
    return { data: { data: [], total: 203, total_pages: 11 }, isLoading: false }
  },
  useFindingStatsApi: () => ({ data: undefined }),
}))

vi.mock('@/features/integrations/api/use-tenant-modules', () => ({
  useModuleEnabled: (m: string) => m === 'branches',
}))

vi.mock('@/lib/permissions', async (orig) => {
  const actual = await orig<typeof import('@/lib/permissions')>()
  return {
    ...actual,
    usePermissions: () => ({ can: (p: string) => !state.denied.includes(p) }),
    useHasPermission: () => true,
    Can: ({ children }: { children: React.ReactNode }) => <>{children}</>,
  }
})

import { Permission } from '@/lib/permissions'
import { RepositoryWorkspace } from './repository-workspace'

// Radix measures a radio in a form.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const HOUR = 3_600_000
const branch = (over: Record<string, unknown> = {}) => ({
  id: 'b1',
  name: 'uat',
  type: 'other',
  isDefault: false,
  isProtected: false,
  lastCommitSha: 'abcdef1234567890',
  lastCommitAt: new Date(Date.now() - 9 * HOUR).toISOString(),
  lastScannedAt: new Date(Date.now() - 9 * HOUR).toISOString(),
  scanStatus: 'passed',
  findingsSummary: { total: 102, bySeverity: { critical: 0, high: 2, medium: 0, low: 0, info: 0 } },
  ...over,
})
const counts = (summary: unknown) => {
  const { total, bySeverity } = summary as { total: number; bySeverity: Record<string, number> }
  return {
    findings_total: total,
    findings_critical: bySeverity.critical ?? 0,
    findings_high: bySeverity.high ?? 0,
    findings_medium: bySeverity.medium ?? 0,
    findings_low: bySeverity.low ?? 0,
  }
}
/** The branch list of the server: exact name, branches only, last scan first. */
const NOT_A_BRANCH = /^(pull|merge-requests|fork)\/|^tag:/
const listBranches = async (url: string) => {
  const { pathname, searchParams: q } = new URL(url, 'http://localhost')
  if (!pathname.endsWith('/branches')) return { data: [], items: [], total: 0 }
  const exact = q.get('exact_name')
  const listed = q.get('sort') === '-is_default' // the page's own list, up to 20 here
  const rows = [...state.branches, ...state.unlisted]
    .map((b) => ({
      type: b.type,
      is_protected: b.isProtected,
      last_commit_sha: b.lastCommitSha,
      last_commit_at: b.lastCommitAt,
      comparable: b.comparable,
      not_comparable_reason: b.notComparableReason,
      ...counts(b.findingsSummary),
      id: b.id,
      name: b.name as string,
      is_default: b.isDefault,
      last_scanned_at: b.lastScannedAt as string | undefined,
      scan_status: b.scanStatus,
    }))
    .filter((b) => !exact || b.name === exact)
    .filter((b) => q.get('can_be_default') !== 'true' || !NOT_A_BRANCH.test(b.name))
  if (q.get('sort') === '-last_scanned_at') {
    rows.sort((a, b) => Date.parse(b.last_scanned_at ?? '0') - Date.parse(a.last_scanned_at ?? '0'))
  }
  const size = listed ? Math.min(20, state.branches.length) : Number(q.get('per_page') ?? 20)
  return { data: rows.slice(0, size), total: rows.length }
}
/** Each test reads the server afresh. */
const render = (ui: ReactElement) =>
  mount(<SWRConfig value={{ provider: () => new Map() }}>{ui}</SWRConfig>)
/** The default branch, and what is read because of it, have answered. */
const defaultRead = async () => {
  await waitFor(() => {
    const urls = api.get.mock.calls.map((c) => String(c[0]))
    expect(urls.some((u) => u.includes('exact_name'))).toBe(true)
  })
  await act(() => Promise.allSettled(api.get.mock.results.map((r) => r.value)))
}
/** Whether the other scanned branches were asked for. */
const askedForOthers = () => api.get.mock.calls.some(([u]) => String(u).includes('can_be_default'))
const openTab = async (name: RegExp) => {
  const user = userEvent.setup()
  render(<RepositoryWorkspace repositoryId="r1" />)
  await user.click(screen.getByRole('tab', { name }))
  await act(() => Promise.allSettled(api.get.mock.results.map((r) => r.value)))
  return user
}

beforeEach(() => {
  state.repository = {}
  state.status = 'active'
  state.branches = []
  state.unlisted = []
  state.search = ''
  findingsApi.mockClear()
  state.denied = []
  state.findingsError = undefined
  Object.values(api).forEach((f) => f.mockReset())
  api.get.mockImplementation(listBranches)
  setAssetsStatus.mockReset()
})

describe('RepositoryWorkspace, values nobody reported', () => {
  it('names no default branch and no visibility', () => {
    render(<RepositoryWorkspace repositoryId="r1" />)
    expect(screen.getAllByText('Default branch not known').length).toBeGreaterThan(0)
    expect(screen.queryByText('main')).toBeNull()
    expect(screen.queryByText(/^private$/i)).toBeNull()
  })

  it('shows nothing for an empty visibility', () => {
    state.repository = { default_branch: 'develop', visibility: '' }
    render(<RepositoryWorkspace repositoryId="r1" />)
    expect(screen.getByText('develop')).toBeInTheDocument()
    expect(screen.queryByText(/^(private|internal|public|unknown)$/i)).toBeNull()
  })

  it('shows them once they are known', () => {
    state.repository = { default_branch: 'develop', visibility: 'internal' }
    render(<RepositoryWorkspace repositoryId="r1" />)
    expect(screen.getByText('develop')).toBeInTheDocument()
    expect(screen.getByText('Internal')).toBeInTheDocument()
    expect(screen.queryByText('Default branch not known')).toBeNull()
  })

  it('lists one branch without a comparison, an author or a guess', async () => {
    state.branches = [branch()]
    await openTab(/Branches/)
    const row = screen.getByText('uat').closest('tr')!
    expect(row.textContent).toContain('102')
    expect(within(row).queryByText('+102')).toBeNull()
    expect(within(row).queryByText('unknown')).toBeNull()
    expect(within(row).queryByText('Not scanned')).toBeNull()
    expect(within(row).getByText('reported 9h ago')).toBeInTheDocument()
    expect(screen.queryByText('Compare branches')).toBeNull()
  })

  it('compares with a default branch that was scanned, also when another row is marked', async () => {
    state.repository = { default_branch: 'develop' }
    state.branches = [
      branch({ comparable: true }),
      branch({ id: 'b2', name: 'develop', findingsSummary: { total: 100, bySeverity: {} } }),
      branch({ id: 'b3', name: 'main', isDefault: true, scanStatus: 'not_scanned' }),
    ]
    await openTab(/Branches/)
    expect(screen.getByText('Compare branches')).toBeInTheDocument()
    expect(within(screen.getByText('uat').closest('tr')!).getByText('+2')).toBeInTheDocument()
  })

  it('shows no better figure for a branch whose scan was not stored', async () => {
    state.repository = { default_branch: 'develop' }
    state.branches = [
      branch({
        comparable: false,
        notComparableReason: 'upload_refused',
        findingsSummary: { total: 63, bySeverity: {} },
      }),
      branch({ id: 'b2', name: 'develop', findingsSummary: { total: 100, bySeverity: {} } }),
    ]
    await openTab(/Branches/)
    const row = screen.getByText('uat').closest('tr')!
    expect(row.textContent).not.toContain('-37')
    expect(within(row).getByText('Not comparable')).toBeInTheDocument()
  })

  it('sets a default branch that was never scanned by its name', async () => {
    state.branches = [branch()]
    api.post.mockResolvedValue({})
    const user = await openTab(/Branches/)
    await user.click(screen.getByRole('button', { name: 'Set default branch' }))
    expect(await screen.findByRole('radio', { name: /uat/ })).toBeChecked()
    await user.click(screen.getByRole('radio', { name: 'Another branch' }))
    await user.type(screen.getByLabelText('Branch name'), 'develop')
    await user.click(screen.getByRole('button', { name: 'Set' }))
    // Never scanned: the same dialog asks once more.
    expect(api.post).not.toHaveBeenCalled()
    expect(await screen.findByRole('alert')).toHaveTextContent(
      /develop has not been scanned yet\. uat was last scanned on .*New findings on uat do not count .*until develop is scanned\./
    )
    await user.click(await screen.findByRole('button', { name: 'Set anyway' }))
    expect(api.post).toHaveBeenCalledWith('/api/v1/repositories/r1/branches', {
      name: 'develop',
      type: 'other',
      is_default: true,
    })
    expect(api.put).not.toHaveBeenCalled()
  })

  it('asks when the code host names another default branch', async () => {
    state.repository = { default_branch: 'uat', host_default_branch: 'trunk' }
    state.branches = [branch({ isDefault: true })]
    api.post.mockResolvedValue({})
    const user = await openTab(/Branches/)
    expect(
      screen.getByText(/The code host says trunk is the default branch. Here it is uat\./)
    ).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Make trunk the default' }))
    expect(api.post).not.toHaveBeenCalled()
    expect(await screen.findByLabelText('Branch name')).toHaveValue('trunk')
    await user.click(screen.getByRole('button', { name: 'Set' }))
    await user.click(await screen.findByRole('button', { name: 'Set anyway' }))
    expect(api.post).toHaveBeenCalledWith('/api/v1/repositories/r1/branches', {
      name: 'trunk',
      type: 'other',
      is_default: true,
    })
  })

  it('says when the default branch was never scanned and offers the scanned one', async () => {
    state.repository = { default_branch: 'aaa' }
    state.branches = [
      branch({
        id: 'b2',
        name: 'aaa',
        isDefault: true,
        scanStatus: 'not_scanned',
        lastScannedAt: undefined,
      }),
      branch({ id: 'b3', name: 'merge-requests/7' }),
      branch({ lastScannedAt: '2026-12-01T10:00:00Z' }),
    ]
    api.put.mockResolvedValue({})
    const user = await openTab(/Branches/)
    expect(
      await screen.findByText(/The default branch aaa was never scanned. uat was scanned on/)
    ).toHaveTextContent('After you correct the default branch, run a pipeline on it once.')
    expect(askedForOthers()).toBe(true)
    await user.click(screen.getByRole('button', { name: 'Make uat the default' }))
    expect(api.put).toHaveBeenCalledWith('/api/v1/repositories/r1/branches/b1/default', {})
  })

  it('asks nothing when the default branch was scanned', async () => {
    state.repository = { default_branch: 'develop' }
    state.branches = [branch(), branch({ id: 'b2', name: 'develop', isDefault: true })]
    await openTab(/Branches/)
    await defaultRead()
    expect(screen.queryByRole('button', { name: /Make .* the default/ })).toBeNull()
    expect(askedForOthers()).toBe(false)
  })

  // The default was scanned and the code host agrees: no hint, but whoever may
  // change the repository can still correct it.
  const settled = () => {
    state.repository = { default_branch: 'main', host_default_branch: 'main' }
    state.branches = [
      branch({ id: 'b2', name: 'main', isDefault: true }),
      branch({ name: 'develop', lastScannedAt: '2026-12-01T10:00:00Z' }),
      branch({ id: 'b3', name: 'old', lastScannedAt: '2026-11-01T10:00:00Z' }),
    ]
  }

  it('changes a known default from the row of another branch', async () => {
    settled()
    api.put.mockResolvedValue({})
    const user = await openTab(/Branches/)
    expect(screen.queryByRole('button', { name: /Make .* the default/ })).toBeNull()
    // The default itself has one action only, to view its findings.
    expect(screen.queryByRole('button', { name: 'Actions for main' })).toBeNull()
    await user.click(screen.getByRole('button', { name: /Actions for old/ }))
    await user.click(screen.getByRole('menuitem', { name: 'Set default branch' }))
    const dialog = screen.getByRole('dialog')
    expect(dialog).toHaveTextContent('Findings only on main stay open.')
    // The last scanned first, never the default itself; the row's one is chosen.
    await within(dialog).findAllByRole('radio')
    const names = within(dialog)
      .getAllByRole('radio')
      .map((r) => r.getAttribute('value'))
    expect(names.slice(0, 2)).toEqual(['develop', 'old'])
    expect(within(dialog).getByRole('radio', { name: /old/ })).toBeChecked()
    await user.click(screen.getByRole('button', { name: 'Set' }))
    expect(api.put).toHaveBeenCalledWith('/api/v1/repositories/r1/branches/b3/default', {})
  })

  it('says what is missing when the name is empty or already the default', async () => {
    settled()
    const user = await openTab(/Branches/)
    await user.click(screen.getByRole('button', { name: /Actions for gitlab/ }))
    await user.click(screen.getByRole('menuitem', { name: 'Set default branch' }))
    await user.click(await screen.findByRole('radio', { name: 'Another branch' }))
    await user.click(screen.getByRole('button', { name: 'Set' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Enter the name of the branch.')
    const name = screen.getByLabelText('Branch name')
    await waitFor(() => expect(name).toHaveFocus())
    await user.type(name, state.repository.default_branch as string)
    expect(screen.queryByRole('alert')).toBeNull()
    await user.click(screen.getByRole('button', { name: 'Set' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(/is already the default branch\./)
    expect(api.put).not.toHaveBeenCalled()
    expect(api.post).not.toHaveBeenCalled()
  })

  it('offers the change in the page menu too', async () => {
    settled()
    const user = await openTab(/Branches/)
    await user.click(screen.getByRole('button', { name: /Actions for gitlab/ }))
    await user.click(screen.getByRole('menuitem', { name: 'Set default branch' }))
    expect(await screen.findByRole('radio', { name: /develop/ })).toBeChecked()
  })

  it('offers no change without the right to change assets', async () => {
    settled()
    state.denied = [Permission.AssetsWrite]
    const user = await openTab(/Branches/)
    expect(screen.getAllByRole('button', { name: 'View findings' })).toHaveLength(3)
    await user.click(screen.getByRole('button', { name: /Actions for gitlab/ }))
    expect(screen.queryByRole('menuitem', { name: 'Set default branch' })).toBeNull()
  })

  it('asks again after a mistyped name is corrected', async () => {
    settled()
    api.put.mockResolvedValue({})
    const user = await openTab(/Branches/)
    await user.click(screen.getByRole('button', { name: /Actions for develop/ }))
    await user.click(screen.getByRole('menuitem', { name: 'Set default branch' }))
    await user.click(await screen.findByRole('radio', { name: 'Another branch' }))
    await user.type(screen.getByLabelText('Branch name'), 'devlop')
    await user.click(screen.getByRole('button', { name: 'Set' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('devlop has not been scanned yet.')
    await user.clear(screen.getByLabelText('Branch name'))
    await user.type(screen.getByLabelText('Branch name'), 'develop')
    expect(screen.queryByRole('alert')).toBeNull()
    await user.click(screen.getByRole('button', { name: 'Set' }))
    expect(api.put).toHaveBeenCalledWith('/api/v1/repositories/r1/branches/b1/default', {})
    expect(api.post).not.toHaveBeenCalled()
  })

  it('sets a branch of the list as the default', async () => {
    state.branches = [branch()]
    api.put.mockResolvedValue({})
    const user = await openTab(/Branches/)
    await user.click(screen.getByRole('button', { name: 'Set default branch' }))
    await screen.findByRole('radio', { name: /uat/ })
    await user.click(screen.getByRole('button', { name: 'Set' }))
    expect(api.put).toHaveBeenCalledWith('/api/v1/repositories/r1/branches/b1/default', {})
  })

  /** 25 branches, all scanned; the page lists the first 20. */
  const many = (last: Record<string, unknown>) => {
    state.repository = { default_branch: last.isDefault ? (last.name as string) : 'x00' }
    state.branches = [
      ...Array.from({ length: 24 }, (_, i) =>
        branch({
          id: `x${i}`,
          name: `x${String(i).padStart(2, '0')}`,
          isDefault: i === 0 && !last.isDefault,
          lastScannedAt: new Date(Date.now() - (i + 1) * HOUR).toISOString(),
        })
      ),
      branch({ id: 'last', lastScannedAt: '2026-11-01T10:00:00Z', ...last }),
    ]
  }
  const typeAnother = async (name: string) => {
    const user = await openTab(/Branches/)
    await user.click(screen.getByRole('button', { name: /Actions for gitlab/ }))
    await user.click(screen.getByRole('menuitem', { name: 'Set default branch' }))
    await user.click(await screen.findByRole('radio', { name: 'Another branch' }))
    await user.type(screen.getByLabelText('Branch name'), name)
    await user.click(screen.getByRole('button', { name: 'Set' }))
    return user
  }

  it('does not call a scanned default never scanned because it is not listed', async () => {
    many({ name: 'main', isDefault: true })
    await openTab(/Branches/)
    await defaultRead()
    expect(screen.queryByText(/was never scanned/)).toBeNull()
  })

  it('stays silent when the default branch could not be read', async () => {
    many({ name: 'main', isDefault: true, lastScannedAt: undefined })
    api.get.mockImplementation(async (url: string) => {
      if (url.includes('exact_name')) throw Object.assign(new Error('x'), { statusCode: 403 })
      return listBranches(url)
    })
    await openTab(/Branches/)
    await defaultRead()
    expect(screen.queryByText(/was never scanned/)).toBeNull()
    expect(screen.queryByRole('button', { name: /Make .* the default/ })).toBeNull()
    expect(askedForOthers()).toBe(false)
  })

  it('claims nothing about the default branch while it is being read', async () => {
    many({ name: 'main', isDefault: true, lastScannedAt: undefined })
    api.get.mockImplementation((url: string) =>
      url.includes('exact_name') ? new Promise(() => {}) : listBranches(url)
    )
    render(<RepositoryWorkspace repositoryId="r1" />)
    await waitFor(() =>
      expect(screen.getByRole('tab', { name: /Branches/ }).textContent).toContain('25')
    )
    expect(api.get.mock.calls.some(([u]) => String(u).includes('exact_name=main'))).toBe(true)
    expect(screen.queryByText(/was never scanned|has not been scanned/)).toBeNull()
    expect(screen.queryByRole('button', { name: /Make .* the default/ })).toBeNull()
    expect(askedForOthers()).toBe(false)
  })

  it('sets a scanned branch that is not listed by its id, without a question', async () => {
    many({ name: 'develop' })
    api.put.mockResolvedValue({})
    await typeAnother('develop')
    await waitFor(() =>
      expect(api.put).toHaveBeenCalledWith('/api/v1/repositories/r1/branches/last/default', {})
    )
    expect(api.post).not.toHaveBeenCalled()
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('sets an unscanned branch that is not listed by its id, after the question', async () => {
    many({ name: 'develop', lastScannedAt: undefined })
    api.put.mockResolvedValue({})
    const user = await typeAnother('develop')
    expect(await screen.findByRole('alert')).toHaveTextContent('develop has not been scanned yet.')
    await user.click(screen.getByRole('button', { name: 'Set anyway' }))
    expect(api.put).toHaveBeenCalledWith('/api/v1/repositories/r1/branches/last/default', {})
    expect(api.post).not.toHaveBeenCalled()
  })

  it('asks about an unknown name although others contain it', async () => {
    many({ name: 'develop-old' })
    await typeAnother('develop')
    expect(await screen.findByRole('alert')).toHaveTextContent('develop has not been scanned yet.')
    expect(api.put).not.toHaveBeenCalled()
    expect(api.post).not.toHaveBeenCalled()
  })

  it('says that a name could not be checked, never that it was not scanned', async () => {
    many({ name: 'develop' })
    api.get.mockImplementation(async (url: string) => {
      if (url.includes('exact_name=develop')) throw new Error('down')
      return listBranches(url)
    })
    await typeAnother('develop')
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('Could not check whether develop was scanned. Try again.')
    expect(alert).not.toHaveTextContent('has not been scanned')
    expect(screen.queryByRole('button', { name: 'Set anyway' })).toBeNull()
    expect(api.put).not.toHaveBeenCalled()
    expect(api.post).not.toHaveBeenCalled()
  })

  it('still takes a name when the scanned branches could not be loaded', async () => {
    many({ name: 'develop' })
    api.put.mockResolvedValue({})
    api.get.mockImplementation(async (url: string) => {
      if (url.includes('can_be_default')) throw Object.assign(new Error('x'), { statusCode: 403 })
      return listBranches(url)
    })
    const user = await openTab(/Branches/)
    await user.click(screen.getByRole('button', { name: /Actions for gitlab/ }))
    await user.click(screen.getByRole('menuitem', { name: 'Set default branch' }))
    expect(await screen.findByText('Could not load the scanned branches.')).toBeInTheDocument()
    await user.type(screen.getByLabelText('Branch name'), 'develop')
    await user.click(screen.getByRole('button', { name: 'Set' }))
    await waitFor(() => expect(api.put).toHaveBeenCalled())
  })

  it('stays open while the change is on its way', async () => {
    many({ name: 'develop' })
    let done = () => {}
    api.put.mockReturnValue(new Promise<void>((r) => (done = r)))
    const user = await typeAnother('develop')
    await waitFor(() => expect(api.put).toHaveBeenCalled())
    await user.keyboard('{Escape}')
    expect(screen.getByRole('dialog')).toBeInTheDocument()
    done()
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  })
})

describe('RepositoryWorkspace', () => {
  it('says nothing about protections and scanners that nobody reported', async () => {
    // The answer carries no such fields: not read is not "off".
    await openTab(/Settings/)
    for (const text of [
      'Security features',
      'Secret scanning',
      'Dependency scanning',
      'Code scanning (SAST)',
      'Branch protection',
      'Signed commits',
      'Security policy',
      'Enabled scanners',
    ]) {
      expect(screen.queryByText(text)).toBeNull()
    }
  })

  it('archives the repository from its settings', async () => {
    setAssetsStatus.mockResolvedValue({ updated: 1 })
    const user = await openTab(/Settings/)
    await user.click(screen.getByRole('button', { name: 'Archive' }))
    expect(setAssetsStatus).toHaveBeenCalledWith(['r1'], 'archived')
  })

  it('does not archive an archived repository again', async () => {
    state.status = 'archived'
    await openTab(/Settings/)
    expect(screen.getByRole('button', { name: 'Archive' })).toBeDisabled()
  })

  it('counts the Findings tab by the total, not the loaded page', () => {
    render(<RepositoryWorkspace repositoryId="r1" />)
    const tab = screen.getByRole('tab', { name: /Findings/ })
    expect(tab.textContent).toContain('203')
    expect(tab.textContent).not.toMatch(/\b20\b(?!\d)/)
  })

  it('names the host provider for a repository with no stored provider', () => {
    render(<RepositoryWorkspace repositoryId="r1" />)
    expect(screen.getAllByText('GitLab').length).toBeGreaterThan(0)
    expect(screen.queryByText('GitHub')).toBeNull()
  })

  it('shows the key figures in the shared metric strip, each number once', () => {
    render(<RepositoryWorkspace repositoryId="r1" />)
    const strip = document.querySelector('[data-slot="metric-strip"]')
    expect(strip).not.toBeNull()
    expect(strip!.querySelectorAll('[data-slot="metric-tile"]').length).toBe(5)
    expect(screen.getByText('Critical and high')).toBeInTheDocument()
    expect(screen.queryByText('Critical/High')).toBeNull()
  })

  it('takes the last scan from a branch when the repository has no date (R11)', async () => {
    state.branches = [branch()]
    render(<RepositoryWorkspace repositoryId="r1" />)
    expect(await screen.findByText('Last scan: 9h ago')).toBeInTheDocument()
    expect(screen.queryByText(/Last scan: Never/)).toBeNull()
  })

  it('counts every branch, not the ones it listed', async () => {
    state.branches = [branch()]
    state.unlisted = [branch({ id: 'b2', name: 'x1' }), branch({ id: 'b3', name: 'x2' })]
    await openTab(/Branches/)
    await waitFor(() =>
      expect(screen.getByRole('tab', { name: /Branches/ }).textContent).toContain('3')
    )
    expect(screen.getByText(/Showing the first 1\./)).toBeInTheDocument()
  })

  it('shows no count for a branch that was never scanned', async () => {
    state.branches = [
      branch({
        scanStatus: 'not_scanned',
        findingsSummary: {
          total: 0,
          bySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
        },
      }),
    ]
    await openTab(/Branches/)
    const row = screen.getByText('uat').closest('tr')!
    expect(within(row).getByTitle('uat has not been scanned yet.')).toBeInTheDocument()
    expect(row.textContent).not.toContain('0 total')
  })

  it('lists the findings of a branch outside the list, never all of them', async () => {
    state.search = 'tab=findings&branch=late'
    state.branches = [branch()]
    state.unlisted = [branch({ id: 'b9', name: 'late' })]
    render(<RepositoryWorkspace repositoryId="r1" />)
    await waitFor(() =>
      expect(findingsApi).toHaveBeenCalledWith(
        expect.objectContaining({ asset_id: 'r1', branch_id: 'b9', out_of_scope: 'include' }),
        { enabled: true }
      )
    )
    // Until the branch is known the list is not asked for at all.
    const whole = findingsApi.mock.calls.filter(
      ([f, c]) => f.page === 1 && !f.branch_id && c.enabled
    )
    expect(whole).toEqual([])
  })

  it('lists nothing for a branch the repository does not have', () => {
    state.search = 'tab=findings&branch=gone'
    render(<RepositoryWorkspace repositoryId="r1" />)
    const list = findingsApi.mock.calls.filter(([f]) => f.page === 1)
    expect(list.length).toBeGreaterThan(0)
    for (const [, config] of list) expect(config).toEqual({ enabled: false })
  })

  const isFor = (url: string, name: string) => url.includes(`exact_name=${name}`)

  it('says that a branch does not exist and leads back to all of them', async () => {
    state.search = 'tab=findings&branch=gone'
    state.branches = [branch()]
    render(<RepositoryWorkspace repositoryId="r1" />)
    expect(await screen.findByText('This repository has no branch gone')).toBeInTheDocument()
    expect(screen.queryByText('No findings match your filters')).toBeNull()
    findingsApi.mockClear()
    await userEvent.setup().click(screen.getByRole('button', { name: 'Show all branches' }))
    // The whole list, also before the address has followed.
    await waitFor(() =>
      expect(findingsApi).toHaveBeenLastCalledWith(
        expect.not.objectContaining({ branch_id: expect.anything() }),
        { enabled: true }
      )
    )
    expect(screen.queryByText('This repository has no branch gone')).toBeNull()
  })

  it('says that a branch could not be read, and reads it again', async () => {
    state.search = 'tab=findings&branch=late'
    state.branches = [branch()]
    state.unlisted = [branch({ id: 'b9', name: 'late' })]
    let broken = true
    api.get.mockImplementation(async (url: string) => {
      if (broken && isFor(url, 'late')) throw new Error('The database is away')
      return listBranches(url)
    })
    render(<RepositoryWorkspace repositoryId="r1" />)
    expect(await screen.findByText("Couldn't load the branch late")).toBeInTheDocument()
    expect(screen.queryByText('No findings match your filters')).toBeNull()
    broken = false
    await userEvent.setup().click(screen.getByRole('button', { name: 'Retry' }))
    await waitFor(() =>
      expect(findingsApi).toHaveBeenCalledWith(expect.objectContaining({ branch_id: 'b9' }), {
        enabled: true,
      })
    )
  })

  it('shows that it is still looking for a branch', async () => {
    state.search = 'tab=findings&branch=late'
    state.branches = [branch()]
    api.get.mockImplementation((url: string) =>
      isFor(url, 'late') ? new Promise(() => {}) : listBranches(url)
    )
    render(<RepositoryWorkspace repositoryId="r1" />)
    await waitFor(() =>
      expect(api.get.mock.calls.some(([u]) => isFor(String(u), 'late'))).toBe(true)
    )
    expect(screen.getByTestId('findings-loading')).toBeInTheDocument()
    expect(screen.queryByText('No findings match your filters')).toBeNull()
  })

  it('does not call a findings list empty that could not be read', () => {
    state.search = 'tab=findings'
    state.findingsError = new Error('The database is away')
    render(<RepositoryWorkspace repositoryId="r1" />)
    expect(screen.getByText("Couldn't load findings")).toBeInTheDocument()
    expect(screen.queryByText('No findings match your filters')).toBeNull()
  })

  it('does not call the branches none when they could not be read', async () => {
    api.get.mockRejectedValue(new Error('The database is away'))
    await openTab(/Branches/)
    expect(screen.getByText("Couldn't load branches")).toBeInTheDocument()
    expect(screen.queryByText(/0 branches/)).toBeNull()
    expect(screen.getByRole('tab', { name: /Branches/ }).textContent).toBe('Branches')
  })

  it('names no number of branches before the server answered', async () => {
    api.get.mockReturnValue(new Promise(() => {}))
    render(<RepositoryWorkspace repositoryId="r1" />)
    await userEvent.setup().click(screen.getByRole('tab', { name: /Branches/ }))
    expect(screen.getByTestId('branches-loading')).toBeInTheDocument()
    expect(screen.queryByText(/0 branches/)).toBeNull()
    expect(screen.getByRole('tab', { name: /Branches/ }).textContent).toBe('Branches')
  })

  it('names no number of findings when they could not be read', () => {
    state.findingsError = new Error('The database is away')
    render(<RepositoryWorkspace repositoryId="r1" />)
    expect(screen.getByRole('tab', { name: /Findings/ }).textContent).toBe('Findings')
  })

  it('asks for the branches once when the list holds them all', async () => {
    state.repository = { default_branch: 'uat' }
    state.branches = [branch(), branch({ id: 'b2', name: 'develop', scanStatus: 'failed' })]
    render(<RepositoryWorkspace repositoryId="r1" />)
    expect(await screen.findByText('1 passed')).toBeInTheDocument()
    await defaultRead()
    const asked = api.get.mock.calls.map(([u]) => String(u)).filter((u) => u.includes('/branches?'))
    // The list and the default branch: a scanned one needs no other to offer.
    expect(asked).toHaveLength(2)
  })

  it('names the language the server sends', () => {
    state.repository = { language: 'Go' }
    render(<RepositoryWorkspace repositoryId="r1" />)
    expect(screen.getByText('Go')).toBeInTheDocument()
  })

  it('says nothing for a missing description', () => {
    render(<RepositoryWorkspace repositoryId="r1" />)
    expect(screen.queryByText('No description')).toBeNull()
  })
})
