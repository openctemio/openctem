import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { aiCheck, groupView, item } from '../../__tests__/fixtures'
import readyActions from '../../__tests__/ready-actions.json'
import type { AICheck, CheckAction, GroupView, NoFalsePositive } from '../../types'
import { ApiClientError } from '@/lib/api/error-handler'

const get = vi.fn()
const post = vi.fn()
const patch = vi.fn()
const visit = vi.fn()
const push = vi.fn()
let search = ''

vi.mock('@/lib/api/client', () => ({
  get: (...a: unknown[]) => get(...a),
  // Being there is told beside everything else, and has its own tests.
  post: async (...a: unknown[]) => (String(a[0]).endsWith('/visits') ? visit(...a) : post(...a)),
  patch: (...a: unknown[]) => patch(...a),
}))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push, replace: vi.fn() }),
  usePathname: () => '/ai-work/c1',
  useSearchParams: () => new URLSearchParams(search),
}))
vi.mock('@/hooks/use-list-params', async () => {
  const { useState } = await import('react')
  return {
    useListParams: () => {
      const [filters, set] = useState<Record<string, string>>(
        Object.fromEntries(new URLSearchParams(search))
      )
      return {
        filters: { verdict: '', why: '', reason: '', one: '', ...filters },
        page: 1,
        perPage: 25,
        pagination: { pageIndex: 0, pageSize: 25 },
        q: '',
        searchTerm: '',
        setSearch: vi.fn(),
        reset: vi.fn(),
        setPagination: vi.fn(),
        setFilter: (k: string, v: string) => set((f) => ({ ...f, [k]: v })),
      }
    },
  }
})
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', slug: 'acme', role: 'member' } }),
}))
vi.mock('@/context/permission-provider', () => ({
  usePermissionsSafe: () => ({ hasPermission: () => true }),
}))
let maySet = true
let mayGive = true
vi.mock('@/lib/permissions', async (real) => ({
  ...(await real<typeof import('@/lib/permissions')>()),
  useCanMutate: () => maySet,
  usePermissions: () => ({
    can: (p: string) => mayGive || p === 'ai:runs:read',
    hasPermission: (p: string) => mayGive || p === 'ai:runs:read',
  }),
}))
vi.mock('@/components/layout', () => ({
  Main: ({ children }: { children: React.ReactNode }) => <main>{children}</main>,
}))
// The finding itself is the triage view's business and has its own tests.
vi.mock('../finding-panel', () => ({
  FindingPanel: ({ findingId }: { findingId: string }) => (
    <div data-testid="finding">{findingId}</div>
  ),
}))

const { AICheckPage } = await import('../check-page')
const { GroupPage } = await import('../group-page')
const { OneByOnePage } = await import('../one-by-one')
const { ResultsPage } = await import('../results-page')
const { UnansweredPage } = await import('../unanswered-page')
const { StartCheckDialog } = await import('../start-check-dialog')
const { AIWorkListPage } = await import('../work-list-page')

const base = '/api/v1/findings/ai-checks/c1'
type Routes = Record<string, unknown>

/** Answers a GET by its path; an unknown path fails the test's read. */
function serve(routes: Routes) {
  get.mockImplementation(async (url: string) => {
    if (!(url in routes)) throw new Error(`no route ${url}`)
    const v = routes[url]
    return typeof v === 'function' ? v() : v
  })
}
const show = (ui: React.ReactElement) =>
  render(<SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{ui}</SWRConfig>)
const button = (name: RegExp | string) => screen.getByRole('button', { name })

beforeEach(() => {
  vi.clearAllMocks()
  search = ''
  maySet = true
  mayGive = true
  sessionStorage.clear()
})

describe('being there', () => {
  it.each([
    ['the check', () => <AICheckPage id="c1" />],
    ['the answers', () => <ResultsPage id="c1" />],
    ['a group', () => <GroupPage id="c1" groupKey="g1" />],
    ['the list one by one', () => <OneByOnePage id="c1" />],
  ])('opening %s is told to the server', async (_, page) => {
    serve({ [base]: aiCheck() })
    show(page())
    await waitFor(() => expect(visit).toHaveBeenCalledWith(`${base}/visits`))
    expect(visit).toHaveBeenCalledOnce()
  })
})

describe('a work opened from its notice', () => {
  it('says that it cannot be found, or seen, and leads back to the list', async () => {
    get.mockRejectedValue(new ApiClientError('not found', 'NOT_FOUND', 404))
    show(<AICheckPage id="c1" />)
    expect(await screen.findByText("Couldn't find AI work")).toBeInTheDocument()
    expect(screen.getByText(/outside what you can see/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'All AI work' })).toHaveAttribute('href', '/ai-work')
  })
})

/** The address of one group of what a person asked. */
const questions = (group: string) =>
  `/api/v1/findings/ai-triage/requests?group=${group}&page=1&per_page=25`

describe('the list of AI work with nothing in it', () => {
  const list = '/api/v1/findings/ai-checks?page=1&per_page=25'
  const none = { needs_look: 0, working: 0, finished: 0 }
  const open = (config: object | (() => never), access?: object, rows: object[] = []) => {
    serve({
      ...(access ? { '/api/v1/me/ai-access': access } : {}),
      [questions('needs_look')]: { data: [], counts: none, total: 0, page: 1, per_page: 25 },
      [list]: { data: rows, total: rows.length, page: 1, per_page: 25, total_pages: 1 },
      '/api/v1/findings/ai-triage/config': config,
      '/api/v1/mcp-access/my-connections': { data: [] },
    })
    show(<AIWorkListPage />)
  }
  const off = { is_enabled: false, reason: 'platform_not_configured' }

  it('AI ready: says how to give the first work', async () => {
    open({ is_enabled: true })
    expect(await screen.findByText('No work given yet')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Open findings' })).toHaveAttribute('href', '/findings')
  })

  it('not on the list of who can use AI: says whom to ask', async () => {
    open({ is_enabled: true, your_role: 'none' }, { role: 'none', ask: ['An Example'] })
    expect(await screen.findByText('You cannot use AI yet')).toBeInTheDocument()
    expect(screen.getByText('Ask one of them for it: An Example.')).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Open findings' })).toBeNull()
  })

  it('AI not ready: an administrator is led to the AI settings', async () => {
    open(off)
    expect(await screen.findByText('AI is not set up yet')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Open the AI settings' })).toHaveAttribute(
      'href',
      '/settings/ai'
    )
    expect(screen.queryByText(/Give to AI/)).toBeNull()
  })

  it('AI not ready: anybody else is told whom to ask', async () => {
    maySet = false
    open(off)
    expect(
      await screen.findByText('Ask an administrator of your organization to set it up.')
    ).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Open the AI settings' })).toBeNull()
    expect(screen.queryByRole('link', { name: 'Open findings' })).toBeNull()
  })

  it('someone who may only read is not told to press a button they do not have', async () => {
    mayGive = false
    open({ is_enabled: true })
    expect(await screen.findByText('No work given yet')).toBeInTheDocument()
    expect(screen.queryByText(/choose Give to AI/)).toBeNull()
    expect(screen.queryByRole('link', { name: 'Open findings' })).toBeNull()
  })

  it('work given before AI was turned off stays in the list', async () => {
    search = 'tab=checks'
    open(off, undefined, [
      { id: 'c1', state: 'done', created_at: '2026-12-24T10:00:00Z', started_by_name: 'An' },
    ])
    expect((await screen.findAllByText('An')).length).toBeGreaterThan(0)
    expect(screen.queryByText('AI is not set up yet')).toBeNull()
  })
})

describe('giving work to the AI', () => {
  const open = (selection: React.ComponentProps<typeof StartCheckDialog>['selection']) =>
    show(<StartCheckDialog open onOpenChange={vi.fn()} selection={selection} />)

  it('sends the filter and the level, no cost limit yet, and opens the work', async () => {
    post.mockResolvedValue({ id: 'c9', not_found: 0 })
    open({ kind: 'filter', filter: { status: 'new' }, total: 13_024 })
    await userEvent.click(button(/Next/))
    expect(post).toHaveBeenCalledWith('/api/v1/findings/ai-checks', {
      filter: { status: 'new' },
      level: 'prepare',
    })
    expect(push).toHaveBeenCalledWith('/ai-work/c9')
  })

  it('a list that stopped counting reads "10,000+", and the server decides whether it fits', () => {
    open({ kind: 'filter', filter: {}, total: 10_000, totalCapped: true })
    expect(screen.getByRole('dialog')).toHaveTextContent(/10[,.]000\+/)
    expect(button(/Next/)).toBeEnabled()
  })

  it('does not send more findings than one piece of work takes', () => {
    open({ kind: 'filter', filter: {}, total: 20_001 })
    expect(button(/Next/)).toBeDisabled()
    expect(screen.getByRole('alert')).toHaveTextContent(/20[,.]?000/)
  })

  it('a refusal stays in the dialog', async () => {
    post.mockRejectedValue(new Error('boom'))
    open({ kind: 'ids', ids: ['f1'] })
    await userEvent.click(button(/Next/))
    expect(await screen.findByTestId('ai-check-error')).toBeInTheDocument()
    expect(push).not.toHaveBeenCalled()
  })
})

describe('the page of one piece of work', () => {
  const page = (over: Partial<AICheck>, more: Routes = {}) => {
    serve({ [base]: aiCheck(over), ...more })
    show(<AICheckPage id="c1" />)
  }

  it('before the start: sets the limit first, then starts', async () => {
    const check = {
      state: 'ready' as const,
      limit_tokens: 0,
      estimate: { questions: 900, tokens: 1_000_000, measured: false, fits: true },
      actions: ['start', 'change', 'cancel'] as CheckAction[],
    }
    const order: string[] = []
    patch.mockImplementation(async (_: string, body: unknown) => {
      order.push(`patch ${JSON.stringify(body)}`)
      return aiCheck(check)
    })
    post.mockImplementation(async (url: string) => {
      order.push(url)
      return aiCheck({ state: 'trial' })
    })
    page(check)
    await userEvent.click(await screen.findByRole('button', { name: 'Try 50 findings first' }))
    await waitFor(() =>
      expect(order).toEqual(['patch {"level":"prepare","limit_tokens":1200000}', `${base}/start`])
    )
  })

  // What the server answers the runner of a ready check without a limit; a
  // server test holds the file to it.
  it('ready without a limit: the field has the suggestion and the work can start', async () => {
    page({
      state: 'ready',
      limit_tokens: 0,
      estimate: { questions: 900, tokens: 138_479, measured: false, fits: false },
      actions: readyActions as CheckAction[],
    })
    expect(await screen.findByLabelText('Stop when this many tokens are used')).toHaveValue(
      '167,000'
    )
    expect(button('Try 50 findings first')).toBeEnabled()
  })

  it('shows no button the server does not allow', async () => {
    page({ state: 'running', actions: [] })
    await screen.findByText(/Findings done/)
    expect(screen.queryByRole('button')).toBeNull()
  })

  it('says why it stands still and offers what helps', async () => {
    page({ held: 'limit', actions: ['change', 'reactivate', 'cancel'] })
    expect(await screen.findByTestId('ai-check-notice')).toHaveAttribute('data-reason', 'limit')
    patch.mockResolvedValue(aiCheck())
    post.mockResolvedValue(aiCheck())
    await userEvent.click(button('Raise the limit'))
    await userEvent.click(button('Raise and continue'))
    await waitFor(() => expect(post).toHaveBeenCalledWith(`${base}/reactivate`, {}))
    expect(patch).toHaveBeenCalledWith(base, { limit_tokens: 2_310_000 })
  })

  it('a wait that ends by itself has nothing to press but the end', async () => {
    page({ held: 'budget', actions: ['cancel'] })
    await screen.findByTestId('ai-check-notice')
    expect(screen.getAllByRole('button').map((b) => b.getAttribute('aria-label'))).toEqual([
      'More actions',
    ])
  })

  it.each(['provider', 'model_away'] as const)(
    '%s: says when it tries next; a person can pause it or ask now',
    async (held) => {
      const waits: Partial<AICheck> = {
        held,
        tries_again_at: new Date(Date.now() + 1_800_000).toISOString(),
        actions: ['suspend', 'reactivate', 'cancel'],
      }
      page(waits)
      expect(await screen.findByTestId('ai-check-notice')).toHaveTextContent(
        /Next try at .*\d{1,2}:\d{2}/
      )
      post.mockResolvedValue(aiCheck(waits))
      await userEvent.click(button('Pause'))
      await waitFor(() => expect(post).toHaveBeenCalledWith(`${base}/suspend`, {}))
      await userEvent.click(button('Try now'))
      await waitFor(() => expect(post).toHaveBeenCalledWith(`${base}/reactivate`, {}))
    }
  )

  it('leaves out a next try that has passed', async () => {
    page({
      held: 'provider',
      tries_again_at: new Date(Date.now() - 60_000).toISOString(),
      actions: [],
    })
    expect(await screen.findByTestId('ai-check-notice')).not.toHaveTextContent('Next try')
  })

  it('a pause of a person offers no second pause', async () => {
    page({ held: 'person', actions: ['suspend', 'reactivate'] })
    await screen.findByRole('button', { name: 'Continue' })
    expect(screen.queryByRole('button', { name: 'Pause' })).toBeNull()
  })

  // A header button shows only its icon on a phone, so what a person presses
  // stands under the header in words, and ending waits behind "More actions".
  it('says in words what can be pressed, at every width', async () => {
    page({ held: 'provider', actions: ['suspend', 'reactivate', 'cancel'] })
    const header = (await screen.findByRole('button', { name: 'More actions' })).closest(
      '[data-slot="page-header"]'
    ) as HTMLElement
    for (const name of ['Pause', 'Try now']) {
      const pressed = screen.getByRole('button', { name })
      expect(header).not.toContainElement(pressed)
      expect(pressed.querySelector('svg')).toBeNull()
    }
    expect(screen.queryByRole('button', { name: 'End the work' })).toBeNull()
  })

  it('ending asks first', async () => {
    page({ actions: ['cancel'] })
    post.mockResolvedValue(aiCheck({ state: 'stopped' }))
    await userEvent.click(await screen.findByRole('button', { name: 'More actions' }))
    await userEvent.click(await screen.findByRole('menuitem', { name: 'End the work' }))
    expect(post).not.toHaveBeenCalled()
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent('Its answers so far stay.')
    await userEvent.click(within(dialog).getByRole('button', { name: 'End the work' }))
    await waitFor(() => expect(post).toHaveBeenCalledWith(`${base}/cancel`, {}))
  })

  it('after the first 500: how the answers held, then on with the rest', async () => {
    page({
      held: 'first_500',
      actions: ['reactivate'],
      looked_at: [{ kind: 'web', false_positives: 148, looked_at: 40, overturned: 1 }],
    })
    expect(await screen.findByText('Looked at by people: 40 of 148')).toBeInTheDocument()
    expect(screen.getByText('Were real: 1')).toBeInTheDocument()
    expect(button('Go on with the rest')).toBeEnabled()
  })
})

describe('when the tokens do not reach', () => {
  const short = {
    questions: 900,
    tokens: 1_000_000,
    measured: false,
    budget_left: 400_000,
    budget_short: 600_000,
    budget_raised_by: 'platform_administrator' as const,
    budget_renews_at: '2026-01-01T00:00:00Z',
    limit_short: 0,
    fits: false,
  }
  const ready = { state: 'ready' as const, actions: ['start'] as CheckAction[] }
  const page = (over: Partial<AICheck>, more: Routes = {}) => {
    serve({ [base]: aiCheck(over), ...more })
    show(<AICheckPage id="c1" />)
  }

  it('says before the start how much is missing, who can raise it and until when it waits', async () => {
    page({ ...ready, estimate: short })
    const note = await screen.findByTestId('ai-check-short')
    expect(note).toHaveTextContent('600,000 tokens are missing this month')
    expect(note).toHaveTextContent('An administrator of the platform can raise the budget')
    expect(note).toHaveTextContent('2026')
  })

  it('says it again after the trial, with what was measured', async () => {
    page(
      { state: 'review', trial_left: 0, actions: ['run'], estimate: { ...short, measured: true } },
      {
        [`${base}/trial`]: [],
        [`${base}/trial/summary`]: { kinds: [], mostly_cannot_tell: false },
      }
    )
    expect(await screen.findByTestId('ai-check-short')).toHaveTextContent('600,000')
  })

  it('names the limit of the work itself apart from the budget of the month', async () => {
    page(
      {
        state: 'review',
        trial_left: 0,
        actions: ['run', 'change'],
        estimate: { ...short, budget_short: 0, limit_short: 50_000 },
      },
      {
        [`${base}/trial`]: [],
        [`${base}/trial/summary`]: { kinds: [], mostly_cannot_tell: false },
      }
    )
    const note = await screen.findByTestId('ai-check-short')
    expect(note).toHaveTextContent('The limit of this work is 50,000 tokens too low')
    expect(note).not.toHaveTextContent('administrator')
  })

  it('says nothing when it reaches', async () => {
    page({ ...ready, estimate: { ...short, budget_short: 0, fits: true } })
    await screen.findByText('Left for AI this month')
    expect(screen.queryByTestId('ai-check-short')).toBeNull()
  })
})

describe('a large piece of work on a model of the organization', () => {
  const note = /Set "Requests at the same time" first/
  const page = (questions: number, settings: object) => {
    serve({
      [base]: aiCheck({
        state: 'ready',
        actions: ['start'],
        estimate: { questions, tokens: 1_000_000, measured: false, fits: true },
      }),
      '/api/v1/organization/settings/ai': {
        ...{ source: 'own', provider: 'openai_compatible', max_parallel: 0 },
        ...settings,
      },
    })
    show(<AICheckPage id="c1" />)
    return screen.findByRole('button', { name: 'Try 50 findings first' })
  }

  // A hosted provider looks for its number too.
  it.each(['openai_compatible', 'openai'])('%s: asks for the number first', async (provider) => {
    const start = await page(1_001, { provider })
    const shown = await screen.findByTestId('ai-check-parallel')
    expect(shown).toHaveTextContent(note)
    expect(within(shown).getByRole('link')).toHaveAttribute('href', '/settings/ai')
    expect(start).toBeEnabled()
  })

  it.each([
    ['the number is chosen', 1_001, { max_parallel: 6 }],
    ['the platform gives the model', 1_001, { source: 'platform' }],
    ['little work', 1_000, {}],
  ])('says nothing: %s', async (_, questions, settings) => {
    await page(questions, settings)
    await act(async () => {})
    expect(screen.queryByTestId('ai-check-parallel')).toBeNull()
  })

  it('does not read the settings for someone who may not change them', async () => {
    maySet = false
    await page(1_001, {})
    expect(screen.queryByTestId('ai-check-parallel')).toBeNull()
    expect(get).not.toHaveBeenCalledWith('/api/v1/organization/settings/ai')
  })
})

// server/docs/specs/ai-check-findings.md: before the start, what cannot be a false positive
describe('what the AI cannot call a false positive', () => {
  const none = (kind: string, reason: NoFalsePositive['reason'], findings: number, of = findings) =>
    ({ kind, reason, findings, of }) satisfies NoFalsePositive
  const ready = (no_false_positive: NoFalsePositive[] | undefined, total = 10_000) => ({
    state: 'ready' as const,
    counts: { ...aiCheck().counts, total, left_out: 0, left_out_reasons: {}, answered: 0 },
    estimate: { questions: 900, tokens: 1_000_000, measured: false, fits: true, no_false_positive },
    actions: ['start', 'change', 'cancel'] as CheckAction[],
  })
  const page = (over: Partial<AICheck>) => {
    serve({ [base]: aiCheck(over) })
    show(<AICheckPage id="c1" />)
  }
  const all = 'With the current settings the AI can only answer Real or Cannot tell.'

  it('says it per kind with the reason, and the person may still start', async () => {
    page(ready([none('code', 'data_level', 9_200), none('network', 'not_recorded', 300, 800)]))
    const note = await screen.findByTestId('ai-check-no-false-positive')
    expect(note).toHaveTextContent('The AI cannot call 9,500 findings a false positive')
    const rows = within(note).getAllByRole('listitem')
    expect(rows.map((r) => r.textContent)).toEqual([
      'Source code, all 9,200: the data level holds back the part that would show it.',
      'Servers and network, 300 of 800: the scanner recorded nothing that would show it.',
      'Most sensitive data sent: Restricted (tab Use cases)',
    ])
    expect(note).not.toHaveTextContent(all)
    expect(button('Try 50 findings first')).toBeEnabled()
  })

  it('a trial will not help while the settings rule it out for every finding', async () => {
    page(ready([none('code', 'data_level', 9_200), none('web', 'evidence_off', 800)]))
    const note = await screen.findByTestId('ai-check-no-false-positive')
    expect(note.textContent?.startsWith('A trial will not help yet.')).toBe(true)
    expect(note).toHaveTextContent('the AI cannot call any of them a false positive')
    // The settings that are missing, each by its name and its tab.
    expect(
      within(note)
        .getAllByRole('link')
        .map((l) => [l.textContent, l.getAttribute('href')])
    ).toEqual([
      ['Most sensitive data sent: Restricted', '/settings/ai?tab=use-cases'],
      ['Send what scanners recorded', '/settings/ai?tab=limits'],
    ])
    expect(note).toHaveTextContent('Use cases')
    expect(note).toHaveTextContent('Limits and data')
    // It may still start, but that is not the main thing to do.
    expect(button('Try 50 findings first')).toBeEnabled()
    expect(button('Try 50 findings first')).toHaveAttribute('data-variant', 'outline')
  })

  it('with some affected the trial stays the main thing', async () => {
    page(ready([none('code', 'data_level', 100, 9_200)]))
    const note = await screen.findByTestId('ai-check-no-false-positive')
    expect(note).toHaveTextContent('The AI cannot call 100 findings a false positive')
    expect(button('Try 50 findings first')).toHaveAttribute('data-variant', 'default')
  })

  it('does not blame the settings when no setting helps', async () => {
    page(ready([none('secrets', 'never', 10_000)]))
    const note = await screen.findByTestId('ai-check-no-false-positive')
    expect(note).toHaveTextContent('Here the AI can only answer Real or Cannot tell.')
    expect(note).not.toHaveTextContent('settings')
    expect(within(note).queryByRole('link')).toBeNull()
  })

  // Those are not asked at all, so "Real" is no possible answer either.
  it('a hidden password, key or token: a person looks, and no setting is named', async () => {
    page(ready([none('code', 'value_hidden', 10_000)]))
    const note = await screen.findByTestId('ai-check-no-false-positive')
    expect(note).toHaveTextContent('The AI cannot call 10,000 findings a false positive')
    expect(note).toHaveTextContent(
      'Source code, all 10,000: the AI is not asked: the value is hidden, so an example and a live password look the same.'
    )
    expect(note).not.toHaveTextContent('Real')
    expect(within(note).queryByRole('link')).toBeNull()
  })

  it('who may change the settings gets the way there', async () => {
    page(ready([none('code', 'data_level', 9_200)]))
    const note = await screen.findByTestId('ai-check-no-false-positive')
    expect(within(note).getByRole('link')).toHaveAttribute('href', '/settings/ai?tab=use-cases')
    expect(note).not.toHaveTextContent('administrator')
  })

  it('others read who can, and get no link', async () => {
    maySet = false
    page(ready([none('code', 'data_level', 9_200)]))
    const note = await screen.findByTestId('ai-check-no-false-positive')
    expect(note).toHaveTextContent('An administrator of the organization can change this')
    expect(note).toHaveTextContent('Most sensitive data sent: Restricted')
    expect(screen.queryByRole('link', { name: /settings/i })).toBeNull()
  })

  it.each([[undefined], [[]], [[none('code', 'data_level', 0, 10)]]])(
    'says nothing when there is nothing to say (%j)',
    async (list) => {
      page(ready(list))
      await screen.findByText('Findings to look at')
      expect(screen.queryByTestId('ai-check-no-false-positive')).toBeNull()
    }
  )

  it('findings without proof are left out, and asked only when the person says so', async () => {
    const counts = {
      ...aiCheck().counts,
      left_out: 300,
      left_out_reasons: { no_code: 250, nothing_recorded: 50 },
    }
    patch.mockResolvedValue(aiCheck({ ...ready([]), state: 'preparing', ask_without_proof: true }))
    page({ ...ready([]), counts })
    expect(await screen.findByText(/250 without stored code/)).toBeInTheDocument()
    expect(screen.getByText(/scan again to get the code/)).toBeInTheDocument()
    const box = screen.getByRole('checkbox', { name: /findings without code or proof/ })
    expect(box).not.toBeChecked()
    await userEvent.click(box)
    expect(patch).toHaveBeenCalledWith(base, { ask_without_proof: true })
    expect(await screen.findByText(/Finding out which findings are the same/)).toBeInTheDocument()
  })

  it('no such choice when nothing was left out for it', async () => {
    page(ready([]))
    await screen.findByText('Findings to look at')
    expect(screen.queryByRole('checkbox', { name: /without code or proof/ })).toBeNull()
  })

  it('opening the page reads the check again after it was told, for a new estimate', async () => {
    let told = false
    visit.mockImplementation(async () => {
      told = true
    })
    serve({ [base]: () => aiCheck(told ? { state: 'preparing' } : ready([])) })
    show(<AICheckPage id="c1" />)
    expect(await screen.findByText(/Finding out which findings are the same/)).toBeInTheDocument()
  })

  it('an old estimate starts nothing: it says so and shows the new one', async () => {
    let now: Partial<AICheck> = ready([])
    patch.mockImplementation(async () => aiCheck(now))
    post.mockImplementation(async () => {
      now = ready([none('code', 'data_level', 9_200)])
      throw new ApiClientError('The AI settings have changed.', 'AI_CHECK_SETTINGS_CHANGED', 409)
    })
    serve({ [base]: () => aiCheck(now) })
    show(<AICheckPage id="c1" />)
    await userEvent.click(await screen.findByRole('button', { name: 'Try 50 findings first' }))
    expect(await screen.findByTestId('ai-check-remade')).toHaveTextContent(
      'The AI settings have changed. The estimate is made again; look at it before you start.'
    )
    expect(await screen.findByTestId('ai-check-no-false-positive')).toBeInTheDocument()
    post.mockResolvedValue(aiCheck({ state: 'trial' }))
    await userEvent.click(button('Try 50 findings first'))
    await waitFor(() => expect(screen.queryByTestId('ai-check-remade')).toBeNull())
  })

  it('another refusal of the start is not blamed on the settings', async () => {
    patch.mockImplementation(async () => aiCheck(ready([])))
    post.mockRejectedValue(new ApiClientError('Set a limit first', 'CONFLICT', 409))
    page(ready([]))
    await userEvent.click(await screen.findByRole('button', { name: 'Try 50 findings first' }))
    await waitFor(() => expect(post).toHaveBeenCalled())
    await waitFor(() => expect(button('Try 50 findings first')).toBeEnabled())
    expect(screen.queryByTestId('ai-check-remade')).toBeNull()
  })
})

describe('the header of a work', () => {
  it('gives the zone of its hours by name', async () => {
    serve({ [base]: aiCheck({ hours: { from: '19:00', to: '07:00', zone: 'Asia/Ho_Chi_Minh' } }) })
    show(<AICheckPage id="c1" />)
    expect(await screen.findByText(/Works from 19:00 to 07:00, GMT\+7\./)).toBeInTheDocument()
  })
})

describe('how long it takes', () => {
  const page = (over: Partial<AICheck>) => {
    serve({ [base]: aiCheck(over) })
    show(<AICheckPage id="c1" />)
  }
  const ready = {
    state: 'ready' as const,
    estimate: { questions: 900, tokens: 1_000_000, measured: false, fits: true },
    actions: ['start'] as CheckAction[],
  }

  it('says it before the start, and where the number comes from', async () => {
    page({ ...ready, time: { seconds_left: 32_400, basis: 'earlier_check' } })
    expect(await screen.findByText('About 9 hours')).toBeInTheDocument()
    expect(screen.getByText('At the speed of your last AI work.')).toBeInTheDocument()
  })

  it.each([undefined, { seconds_left: null, basis: null }])(
    'before the start says that the trial measures it (%j)',
    async (time) => {
      page({ ...ready, time })
      expect(await screen.findByText('The trial measures it')).toBeInTheDocument()
    }
  )

  it('names the findings that are too large for the model', async () => {
    page({
      ...ready,
      counts: { ...aiCheck().counts, left_out: 12, left_out_reasons: { too_large: 12 } },
    })
    expect(await screen.findByText('Left out: 12 too large for the model')).toBeInTheDocument()
  })

  it('says it while the AI works, and that hours of the day are not counted in', async () => {
    page({
      time: { seconds_left: 32_400, basis: 'last_hour' },
      hours: { from: '20:00', to: '06:00', zone: 'UTC' },
    })
    expect(await screen.findByTestId('ai-check-time')).toHaveTextContent(
      'Time left: about 9 hours. At the speed of the last hour. Only the hours in which it works are counted.'
    )
  })

  it('does not guess while the AI works', async () => {
    page({ time: { seconds_left: null, basis: null } })
    expect(await screen.findByTestId('ai-check-time')).toHaveTextContent(
      'Time left: not known yet.'
    )
  })

  it.each([{ held: 'person' as const }, { state: 'done' as const }])(
    'says nothing of it when no work goes on (%j)',
    async (over) => {
      page(over)
      await screen.findByText(/Findings done/)
      expect(screen.queryByTestId('ai-check-time')).toBeNull()
    }
  )
})

describe('one list of what is decided one by one', () => {
  const list = (page: number) => `${base}/one-by-one?page=${page}&per_page=100`
  const answer = { verdict: 'likely_false_positive', reasons: [] }
  const f = (id: string, group: string) => ({
    ...item(id, { severity: 'critical' }),
    group,
    answer: 'likely_false_positive',
  })
  const decide = { actions: ['decide'] as CheckAction[] }
  const key = (k: string) => fireEvent.keyDown(document.body, { key: k })
  const page = (items: unknown[], more: Routes = {}, check: Partial<AICheck> = decide) => {
    serve({
      [base]: aiCheck(check),
      [list(1)]: { items, total: items.length, page: 1, per_page: 100 },
      [`${base}/answers/a`]: answer,
      [`${base}/answers/b`]: answer,
      ...more,
    })
    show(<OneByOnePage id="c1" />)
  }

  it('names the texts of which the AI saw only a part, and what is missing, in words', async () => {
    page([f('a', 'g1')], {
      [`${base}/answers/a`]: {
        ...answer,
        cut: ['finding.http_response', 'something.new'],
        missing: ['finding.http_request'],
      },
    })
    expect(
      await screen.findByText(
        'Too long to send whole. The AI saw only the matching part of: the response, other text.'
      )
    ).toBeInTheDocument()
    expect(screen.getByText('Missing: the request')).toBeInTheDocument()
  })

  it('says why the AI did not judge a hidden password, key or token', async () => {
    page([f('a', 'g1')], {
      [`${base}/answers/a`]: { verdict: 'cannot_tell', why: 'value_hidden', reasons: [] },
    })
    expect(
      await screen.findByText(
        'The AI was not asked: the value is hidden, so an example and a live password look the same. A person looks at each one.'
      )
    ).toBeInTheDocument()
  })

  it('goes on and back by keyboard, across groups', async () => {
    page([f('a', 'g1'), f('b', 'g2')])
    expect(await screen.findByTestId('finding')).toHaveTextContent('a')
    key('j')
    expect(screen.getByTestId('finding')).toHaveTextContent('b')
    key('k')
    expect(screen.getByTestId('finding')).toHaveTextContent('a')
    key('k')
    expect(screen.getByTestId('finding')).toHaveTextContent('a')
    key('ArrowRight')
    expect(screen.getByTestId('finding')).toHaveTextContent('b')
  })

  it('takes no decision before the evidence is on the screen', async () => {
    let ready: (v: unknown) => void = () => {}
    page([f('a', 'g1')], { [`${base}/answers/a`]: () => new Promise((r) => (ready = r)) })
    await screen.findByTestId('finding')
    key('2')
    expect(screen.queryByRole('dialog')).toBeNull()
    await act(async () => ready(answer))
    post.mockResolvedValue({ decide_now: 0, to_approval: 1, token: 't' })
    key('2')
    await screen.findByRole('dialog')
  })

  it('decides one finding in its own group, then shows the next', async () => {
    page([f('a', 'g7'), f('b', 'g2')])
    post.mockImplementation(async (url: string) =>
      url.endsWith('/preview')
        ? {
            token: 't',
            decide_now: 0,
            to_approval: 1,
            not_allowed: 0,
            changed: 0,
            one_by_one: 0,
            remaining: 0,
            step_up_required: false,
            note_min_length: 1,
          }
        : { choice: 'false_positive', counts: { approval: 1 } }
    )
    await waitFor(() => expect(button(/^False positive/)).toBeEnabled())
    key('2')
    await userEvent.type(await screen.findByLabelText('Your reason'), 'fixed list')
    const dialog = screen.getByRole('dialog')
    await userEvent.click(within(dialog).getByRole('button', { name: /as false positive/ }))
    await waitFor(() =>
      expect(post).toHaveBeenLastCalledWith(
        `${base}/answer-groups/g7/apply`,
        expect.objectContaining({ finding_id: 'a', choice: 'false_positive' })
      )
    )
    await waitFor(() => expect(screen.getByTestId('finding')).toHaveTextContent('b'))
    // Going back shows it as decided, with nothing to decide twice.
    await userEvent.click(button(/^Back/))
    expect(screen.getByText('You have decided this one.')).toBeInTheDocument()
    expect(button(/^False positive/)).toBeDisabled()
  })

  const seen = {
    token: 't',
    decide_now: 0,
    to_approval: 1,
    not_allowed: 0,
    changed: 0,
    one_by_one: 0,
    remaining: 0,
    step_up_required: false,
    note_min_length: 1,
  }

  it('a held key or a key typed in a field decides nothing', async () => {
    page([f('a', 'g1'), f('b', 'g2')])
    await waitFor(() => expect(button(/^False positive/)).toBeEnabled())
    for (const k of ['1', '2', 'j', 'ArrowRight']) {
      fireEvent.keyDown(document.body, { key: k, repeat: true })
    }
    for (const tag of ['input', 'textarea', 'select']) {
      const field = document.body.appendChild(document.createElement(tag))
      for (const k of ['1', '2', 'j', 'ArrowRight']) fireEvent.keyDown(field, { key: k })
      field.remove()
    }
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(post).not.toHaveBeenCalled()
    expect(screen.getByTestId('finding')).toHaveTextContent('a')
  })

  it('a slow answer: sent again before it comes, it decides once', async () => {
    page([f('a', 'g1'), f('b', 'g2')])
    let answered: (v: unknown) => void = () => {}
    post.mockImplementation((url: string) =>
      url.endsWith('/preview') ? Promise.resolve(seen) : new Promise((r) => (answered = r))
    )
    await waitFor(() => expect(button(/^False positive/)).toBeEnabled())
    key('2')
    await userEvent.type(await screen.findByLabelText('Your reason'), 'fixed list')
    const dialog = screen.getByRole('dialog')
    const form = dialog.querySelector('form') as HTMLFormElement
    // Both in one go, before the page can show that it is saving.
    act(() => {
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
    })
    const applied = () => post.mock.calls.filter(([u]) => String(u).endsWith('/apply'))
    await waitFor(() => expect(applied()).toHaveLength(1))
    // The keys of the page decide nothing while the dialog waits.
    key('1')
    key('2')
    key('j')
    fireEvent.submit(form)
    await act(async () => answered({ choice: 'false_positive', counts: { approval: 1 } }))
    await waitFor(() => expect(screen.getByTestId('finding')).toHaveTextContent('b'))
    expect(applied()).toHaveLength(1)
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('somebody else decided it meanwhile: says so and decides nothing', async () => {
    page([f('a', 'g1')])
    post.mockResolvedValue({ ...seen, to_approval: 0, changed: 1 })
    await waitFor(() => expect(button(/^False positive/)).toBeEnabled())
    key('2')
    const dialog = await screen.findByRole('dialog')
    expect(await within(dialog).findByText(/changed since the AI looked/)).toBeInTheDocument()
    // Nothing to fill in and nothing to press for zero findings.
    expect(within(dialog).queryByLabelText('Your reason')).toBeNull()
    expect(within(dialog).queryByRole('combobox')).toBeNull()
    expect(within(dialog).queryByRole('button', { name: /as false positive/ })).toBeNull()
    expect(within(dialog).getAllByRole('button', { name: 'Close' }).length).toBeGreaterThan(0)
    expect(post.mock.calls.every(([u]) => String(u).endsWith('/preview'))).toBe(true)
  })

  it('when the rules refuse it, another reason can still be tried', async () => {
    page([f('a', 'g1')])
    post.mockResolvedValue({ ...seen, to_approval: 0, not_allowed: 1 })
    await waitFor(() => expect(button(/^False positive/)).toBeEnabled())
    key('2')
    const dialog = await screen.findByRole('dialog')
    expect(await within(dialog).findByText(/the rules do not allow it/)).toBeInTheDocument()
    expect(within(dialog).getByRole('combobox')).toBeInTheDocument()
    expect(within(dialog).queryByLabelText('Your reason')).toBeNull()
  })

  it('at the end says how many still wait and starts over', async () => {
    page([f('a', 'g1')])
    await screen.findByTestId('finding')
    key('j')
    expect(await screen.findByText('1 finding still waits.')).toBeInTheDocument()
    await userEvent.click(button('Look at them again'))
    expect(await screen.findByTestId('finding')).toHaveTextContent('a')
  })

  it.each([
    ['advice only', { ...decide, level: 'advise' as const }],
    ['no right to decide', { actions: [] }],
  ])('%s: does not read the list', async (_, check) => {
    page([f('a', 'g1')], {}, check)
    await screen.findByRole('status')
    expect(get.mock.calls.some(([u]) => String(u).includes('one-by-one'))).toBe(false)
    expect(screen.queryByTestId('finding')).toBeNull()
  })
})

describe('the trial', () => {
  const trial = [
    {
      finding_id: 'f1',
      title: 'One',
      severity: 'high',
      known_exploited: false,
      kind: 'web',
      ready: true,
    },
    {
      finding_id: 'f2',
      title: 'Two',
      severity: 'low',
      known_exploited: false,
      kind: 'web',
      ready: true,
    },
  ]
  const review = { state: 'review' as const, trial_left: 2, actions: ['judge'] as CheckAction[] }

  it('hides the answer until the person has said theirs, then shows both', async () => {
    let items: unknown[] = [{ ...trial[0], answer: 'likely_false_positive' }, trial[1]]
    serve({ [base]: aiCheck(review), [`${base}/trial`]: () => items })
    post.mockImplementation(async () => {
      items = [{ ...trial[0], judgement: 'real', answer: 'likely_false_positive' }, trial[1]]
      return {
        verdict: 'likely_false_positive',
        reasons: [{ text: 'Fixed list', quote: 'ids := x', field: 'code', from: 0, to: 8 }],
      }
    })
    show(<AICheckPage id="c1" />)
    expect(await screen.findByTestId('finding')).toHaveTextContent('f1')
    expect(document.body.textContent).not.toMatch(/likely false positive/i)
    expect(screen.getByText('0 of 2 judged')).toBeInTheDocument()
    fireEvent.keyDown(document.body, { key: '1' })
    expect(await screen.findByTestId('ai-check-compare')).toHaveTextContent(
      'You: Real. The AI: Likely false positive.'
    )
    expect(post).toHaveBeenCalledWith(`${base}/judgements/f1`, { judgement: 'real' })
    // It stays until the person goes on.
    expect(screen.getByTestId('finding')).toHaveTextContent('f1')
    await userEvent.click(button('Next'))
    expect(screen.getByTestId('finding')).toHaveTextContent('f2')
  })

  it('a held key gives one answer, not many', async () => {
    serve({ [base]: aiCheck(review), [`${base}/trial`]: trial })
    show(<AICheckPage id="c1" />)
    await screen.findByTestId('finding')
    fireEvent.keyDown(document.body, { key: '1', repeat: true })
    fireEvent.keyDown(document.body, { key: '1', ctrlKey: true })
    expect(post).not.toHaveBeenCalled()
  })

  it('two keys before the first answer is saved: the first counts', async () => {
    serve({ [base]: aiCheck(review), [`${base}/trial`]: trial })
    post.mockReturnValue(new Promise(() => {}))
    show(<AICheckPage id="c1" />)
    await screen.findByTestId('finding')
    act(() => {
      for (const k of ['1', '2']) {
        document.body.dispatchEvent(new KeyboardEvent('keydown', { key: k, bubbles: true }))
      }
    })
    expect(post).toHaveBeenCalledTimes(1)
    expect(post).toHaveBeenCalledWith(`${base}/judgements/f1`, { judgement: 'real' })
  })

  it('somebody else only reads that it is not theirs', async () => {
    serve({ [base]: aiCheck({ ...review, actions: [] }), [`${base}/trial`]: trial })
    show(<AICheckPage id="c1" />)
    await screen.findByText(/Only the person who gave this work/)
    fireEvent.keyDown(document.body, { key: '1' })
    expect(post).not.toHaveBeenCalled()
  })

  it('says when the AI called none of a kind a false positive, and what it takes to pass', async () => {
    const kind = (k: string, judged: number, says: string, false_positives = 0) => ({
      ...{ kind: k, judged, compared: judged - 3, cannot_tell: 3, agree: judged - 3 },
      ...{ false_positives, but_real: 0, left: 100, says },
    })
    serve({
      [base]: aiCheck({ state: 'review', trial_left: 0, actions: ['run', 'enlarge'] }),
      [`${base}/trial`]: [],
      [`${base}/trial/summary`]: {
        kinds: [kind('code', 20, 'none_false'), kind('web', 7, 'too_little')],
        mostly_cannot_tell: false,
      },
    })
    show(<AICheckPage id="c1" />)
    const [code, web] = (await screen.findAllByRole('listitem')).filter((l) =>
      l.textContent?.includes('Same as you')
    )
    expect(code).toHaveTextContent('The AI called none of these a false positive')
    expect(code).not.toHaveTextContent('Too few to say')
    expect(code).toHaveTextContent('Same as you: 17 of 17')
    expect(code).toHaveTextContent('Cannot tell: 3')
    // It may go on, but ten more would not change what the AI says.
    expect(within(code).getByRole('checkbox')).toBeInTheDocument()
    expect(within(code).queryByRole('button', { name: 'Try 10 more' })).toBeNull()
    expect(web).toHaveTextContent('Too few to say')
    expect(
      screen.getByText(
        /at least 90% are the same as you said and the AI calls no real Critical or High finding false/
      )
    ).toBeInTheDocument()
  })

  it('the result runs only the kinds that passed, or that the person added', async () => {
    const kind = (k: string, says: string) => ({
      kind: k,
      judged: 10,
      compared: 10,
      cannot_tell: 0,
      agree: 9,
      false_positives: 3,
      but_real: 0,
      left: 100,
      says,
    })
    serve({
      [base]: aiCheck({ state: 'review', trial_left: 0, actions: ['run', 'enlarge'] }),
      [`${base}/trial`]: [],
      [`${base}/trial/summary`]: {
        kinds: [kind('code', 'bad'), kind('cloud', 'too_little'), kind('web', 'good')],
        mostly_cannot_tell: false,
      },
    })
    post.mockResolvedValue(aiCheck())
    show(<AICheckPage id="c1" />)
    const boxes = await screen.findAllByRole('checkbox')
    expect(boxes).toHaveLength(1)
    await userEvent.click(boxes[0])
    await userEvent.click(button('Go on with the next 500'))
    expect(post).toHaveBeenCalledWith(`${base}/run`, { kinds: ['cloud', 'web'] })
  })
})

describe('a group of answers', () => {
  const g = `${base}/answer-groups/g1`
  const answer = { verdict: 'likely_false_positive', reasons: [] }
  const decide = { actions: ['decide'] as CheckAction[] }
  const page = (group: Partial<GroupView>, check: Partial<AICheck> = decide, more: Routes = {}) => {
    serve({
      [base]: aiCheck(check),
      [`${g}?per_page=100`]: groupView(group),
      [`${g}?per_page=100&one_by_one=true`]: groupView({ total: 0 }),
      [`${base}/answers/a`]: answer,
      [`${base}/answers/b`]: answer,
      ...more,
    })
    show(<GroupPage id="c1" groupKey="g1" />)
  }

  it('cannot be decided before every example is open', async () => {
    page({ sample: [item('a'), item('b')] })
    expect(await screen.findByText('Look at 1 more example before you decide.')).toBeInTheDocument()
    expect(button('Mark as false positive')).toBeDisabled()
    // Only the example on the screen is read: reading it counts as looked at.
    expect(get.mock.calls.some(([u]) => u === `${base}/answers/b`)).toBe(false)
    await userEvent.click(button('Next example'))
    await waitFor(() => expect(button('Mark as false positive')).toBeEnabled())
  })

  it('an example whose answer could not be read does not count', async () => {
    page({ sample: [item('a')] }, decide, {
      [`${base}/answers/a`]: () => Promise.reject(new Error('boom')),
    })
    await screen.findByText('Look at 1 more example before you decide.')
    await act(async () => {
      await new Promise((r) => setTimeout(r, 30))
    })
    expect(button('Mark as false positive')).toBeDisabled()
  })

  it('previews, needs a reason, and decides exactly what the preview showed', async () => {
    page({ sample: [item('a', { opened: true })] })
    let n = 0
    post.mockImplementation(async (url: string) =>
      url.endsWith('/preview')
        ? {
            token: `t${++n}`,
            decide_now: 36,
            to_approval: 3,
            not_allowed: 0,
            changed: 1,
            one_by_one: 0,
            remaining: 0,
            step_up_required: false,
            note_min_length: 10,
          }
        : { choice: 'false_positive', counts: { done: 36, approval: 3 }, bulk_id: 'b1' }
    )
    await waitFor(() => expect(button('Mark as false positive')).toBeEnabled())
    await userEvent.click(button('Mark as false positive'))
    expect(await screen.findByText('36 are marked as false positive now.')).toBeInTheDocument()
    expect(screen.getByText("Need a second person's approval: 3 findings.")).toBeInTheDocument()
    const save = button('Mark 39 as false positive')
    expect(save).toBeDisabled()
    await userEvent.type(screen.getByLabelText('Your reason'), 'fixed list in code')
    await userEvent.click(save)
    await waitFor(() =>
      expect(post).toHaveBeenLastCalledWith(
        `${g}/apply`,
        expect.objectContaining({
          choice: 'false_positive',
          note: 'fixed list in code',
          token: 't2',
        })
      )
    )
  })

  it('stops when the numbers changed between looking and pressing', async () => {
    page({ sample: [item('a', { opened: true })] })
    let now = 40
    post.mockImplementation(async () => ({
      token: 't',
      decide_now: now--,
      to_approval: 0,
      not_allowed: 0,
      changed: 0,
      one_by_one: 0,
      remaining: 0,
      step_up_required: false,
      note_min_length: 1,
    }))
    await waitFor(() => expect(button('Mark as false positive')).toBeEnabled())
    await userEvent.click(button('Mark as false positive'))
    await userEvent.type(await screen.findByLabelText('Your reason'), 'x')
    await userEvent.click(await screen.findByRole('button', { name: 'Mark 40 as false positive' }))
    expect(await screen.findByTestId('ai-check-decide-error')).toHaveTextContent(/changed/)
    expect(post.mock.calls.some(([u]) => String(u).endsWith('/apply'))).toBe(false)
  })

  it('stops when as many findings are left but not the same ones', async () => {
    page({ sample: [item('a', { opened: true })] })
    let changed = 0
    post.mockImplementation(async () => ({
      token: 't',
      decide_now: 40,
      to_approval: 0,
      not_allowed: 0,
      changed: changed++,
      one_by_one: 0,
      remaining: 0,
      step_up_required: false,
      note_min_length: 1,
    }))
    await waitFor(() => expect(button('Mark as false positive')).toBeEnabled())
    await userEvent.click(button('Mark as false positive'))
    await userEvent.type(await screen.findByLabelText('Your reason'), 'x')
    await userEvent.click(await screen.findByRole('button', { name: 'Mark 40 as false positive' }))
    expect(await screen.findByTestId('ai-check-decide-error')).toHaveTextContent(/changed/)
    expect(post.mock.calls.some(([u]) => String(u).endsWith('/apply'))).toBe(false)
  })

  it('with many reasons the decision is for one of them', async () => {
    const reasons = [
      { key: 'r1', quote: 'a fixed list', findings: 30, waiting: 30 },
      { key: 'r2', quote: 'a test file', findings: 10, waiting: 10 },
    ]
    page({ per_reason: true, reasons, sample: [item('a')] }, decide, {
      [`${g}?per_page=100&reason=r2`]: groupView({
        per_reason: true,
        findings: 10,
        sample: [item('b', { opened: true, reason: 'r2' })],
      }),
    })
    await screen.findByText(/many different reasons/)
    expect(button('Mark as false positive')).toBeDisabled()
    await userEvent.click(button(/a test file/))
    await waitFor(() => expect(button('Mark as false positive')).toBeEnabled())
    post.mockResolvedValue({ decide_now: 10, to_approval: 0, token: 't' })
    await userEvent.click(button('Mark as false positive'))
    await waitFor(() =>
      expect(post).toHaveBeenCalledWith(
        `${g}/preview`,
        expect.objectContaining({ reason: 'r2', choice: 'false_positive' })
      )
    )
  })

  it.each([
    ['advice only', { ...decide, level: 'advise' as const }],
    ['no right to decide', { actions: [] }],
  ])('%s: nothing to decide with', async (_, check) => {
    page({ sample: [item('a', { opened: true })] }, check)
    await screen.findByText(/Example 1 of 1/)
    const b = screen.queryByRole('button', { name: 'Mark as false positive' })
    if (b) expect(b).toBeDisabled()
  })

  it('leads to the one list for what no group decision covers', async () => {
    page({ sample: [item('a')] }, decide, {
      [`${g}?per_page=100&one_by_one=true`]: groupView({ total: 3 }),
    })
    expect(
      await screen.findByRole('link', { name: 'Decide all of this work one by one' })
    ).toHaveAttribute('href', '/ai-work/c1/one-by-one')
  })

  it('text from a finding or the model stays text', async () => {
    page({ check_name: '<img src=x onerror=alert(1)>', sample: [item('a')] }, decide, {
      [`${base}/answers/a`]: {
        verdict: 'likely_false_positive',
        reasons: [
          {
            text: '<b>bold</b> [link](https://x.example)',
            quote: '<script>probe</script>',
            field: 'code',
            from: 0,
            to: 5,
          },
        ],
      },
    })
    await screen.findByText(/<b>bold<\/b>/)
    expect(document.querySelector('main script, main img, main b, main a[href^="http"]')).toBeNull()
  })
})

// server/docs/specs/ai-check-findings.md R48: the AI was not asked, a person looks
describe('findings whose value is hidden', () => {
  const said =
    'The AI was not asked: the value is hidden, so an example and a live password look the same. A person looks at each one.'
  const hidden = { verdict: 'cannot_tell' as const, why: 'value_hidden' }
  const url = (q: string) => `${base}/answer-groups?${q}&page=1&per_page=25`
  const list = (...data: GroupView[]) => ({ data, page: 1, per_page: 25, has_more: false })
  const both = list(
    groupView({ ...hidden, key: 'h', check_name: 'Password in code' }),
    groupView({ verdict: 'cannot_tell', why: 'no_evidence', key: 'e', check_name: 'Old cipher' })
  )
  const results = (more: Routes, check: Partial<AICheck> = {}) => {
    serve({ [base]: aiCheck(check), ...more })
    show(<ResultsPage id="c1" />)
  }

  it('the list says it, and one press shows only them', async () => {
    search = 'verdict=cannot_tell'
    results(
      {
        [url('verdict=cannot_tell')]: both,
        [url('verdict=cannot_tell&why=value_hidden')]: list(both.data[0]),
      },
      { counts: { ...aiCheck().counts, value_hidden: 40 } }
    )
    expect((await screen.findAllByText(said)).length).toBeGreaterThan(0)
    expect(screen.getAllByText('Old cipher').length).toBeGreaterThan(0)
    const only = button('Only not asked')
    expect(only).toHaveAttribute('aria-pressed', 'false')
    await userEvent.click(only)
    await waitFor(() => expect(screen.queryByText('Old cipher')).toBeNull())
    expect(screen.queryByText('Suggested by AI check')).toBeNull()
    expect(screen.getAllByText('Password in code').length).toBeGreaterThan(0)
    await userEvent.click(button('Only not asked'))
    expect((await screen.findAllByText('Old cipher')).length).toBeGreaterThan(0)
  })

  it('offers it when the check has such findings on another page of the list', async () => {
    search = 'verdict=cannot_tell'
    results(
      { [url('verdict=cannot_tell')]: list(both.data[1]) },
      { counts: { ...aiCheck().counts, value_hidden: 7 } }
    )
    await screen.findAllByText('Old cipher')
    expect(button('Only not asked')).toBeInTheDocument()
  })

  it('offers no filter that would find nothing, nor under another answer', async () => {
    search = 'verdict=cannot_tell'
    results({ [url('verdict=cannot_tell')]: list(both.data[1]) })
    await screen.findAllByText('Old cipher')
    expect(screen.queryByRole('button', { name: 'Only not asked' })).toBeNull()
  })

  it('the answer shown is chosen from one menu, never none', async () => {
    results({
      [url('verdict=likely_false_positive')]: list(groupView({ check_name: 'Seen before' })),
      [url('verdict=real')]: list(groupView({ verdict: 'real', check_name: 'A real one' })),
    })
    await screen.findAllByText('Seen before')
    // A phone would hold it behind a Filters button: the list then never says which answer it shows.
    expect(screen.queryByRole('button', { name: /^Filters/ })).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: /^Answer: / }))
    expect(screen.getAllByRole('menuitemradio')).toHaveLength(3)
    await userEvent.click(screen.getByRole('menuitemradio', { name: /real/i }))
    expect((await screen.findAllByText('A real one')).length).toBeGreaterThan(0)
  })

  it('a filter left in the address does not narrow another answer', async () => {
    search = 'verdict=real&why=value_hidden'
    results({
      [url('verdict=real')]: list(groupView({ verdict: 'real', check_name: 'A real one' })),
    })
    expect((await screen.findAllByText('A real one')).length).toBeGreaterThan(0)
    expect(screen.queryByRole('button', { name: 'Only not asked' })).toBeNull()
  })

  it.each(['prepare', 'advise'] as const)(
    'the page of the group says it once, not as the word of the AI (%s)',
    async (level) => {
      const view = groupView({ ...hidden, check_name: 'Password in code' })
      serve({ [base]: aiCheck({ level }), [`${base}/answer-groups/g1?per_page=100`]: view })
      show(<GroupPage id="c1" groupKey="g1" />)
      expect(await screen.findByText(said)).toBeInTheDocument()
      expect(screen.queryByText('Suggested by AI check')).toBeNull()
    }
  )

  it('goes through all of them, past the first hundred', async () => {
    const ids = Array.from({ length: 101 }, (_, i) => `f${i}`)
    const view = (from: number) =>
      groupView({ ...hidden, total: 101, items: ids.slice(from, from + 100).map((x) => item(x)) })
    serve({
      [base]: aiCheck(),
      [`${base}/answer-groups/g1?per_page=100`]: view(0),
      [`${base}/answer-groups/g1?per_page=100&page=2`]: view(100),
      ...Object.fromEntries(ids.map((x) => [`${base}/answers/${x}`, { ...hidden, reasons: [] }])),
    })
    show(<GroupPage id="c1" groupKey="g1" />)
    expect(await screen.findByText('Finding 1 of 101')).toBeInTheDocument()
    const next = () => fireEvent.click(button('Next finding'))
    for (let i = 0; i < 100; i++) next()
    expect(await screen.findByText('Finding 101 of 101')).toBeInTheDocument()
    await waitFor(() => expect(screen.getByTestId('finding')).toHaveTextContent('f100'))
    expect(button('Next finding')).toBeDisabled()
  })

  it('the answer to one finding is not marked as the word of the AI', async () => {
    serve({
      [base]: aiCheck(),
      [`${base}/answer-groups/g1?per_page=100`]: groupView({ ...hidden, items: [item('a')] }),
      [`${base}/answers/a`]: { ...hidden, reasons: [] },
    })
    show(<GroupPage id="c1" groupKey="g1" />)
    await waitFor(() => expect(screen.getAllByText(said)).toHaveLength(2))
    expect(screen.queryByText('Suggested by AI check')).toBeNull()
  })
})

describe('the findings without an answer', () => {
  const one = {
    ...{ finding_id: 'a/b', title: 'SQL query', severity: 'high', known_exploited: false },
    ...{ kind: 'code', location: 'src/a.go:3' },
  }

  it('says for each why, and opens the finding', async () => {
    serve({
      [base]: aiCheck(),
      [`${base}/unanswered?page=1&per_page=25`]: {
        data: [
          { ...one, outcome: 'left_out', reason: 'no_code' },
          { ...one, finding_id: 'c', outcome: 'failed', reason: 'invalid_response' },
          { ...one, finding_id: 'd', outcome: 'left_out', reason: 'a_newer_reason' },
          { ...one, finding_id: 'e', outcome: 'failed', reason: 'no_answer' },
        ],
        ...{ total: 4, page: 1, per_page: 25 },
      },
    })
    show(<UnansweredPage id="c1" />)
    expect((await screen.findAllByText('Not asked: without stored code')).length).toBeGreaterThan(0)
    expect(screen.getAllByText('High').length).toBeGreaterThan(0)
    expect(screen.getAllByText(/answer that could not be read/).length).toBeGreaterThan(0)
    // It says what to do, so the table gives it a second line.
    expect(
      screen
        .getAllByText(/answer that could not be read/)
        .some((e) => e.matches('[data-slot=cell-text]'))
    ).toBe(true)
    expect(screen.getAllByText('The AI gave no answer.').length).toBeGreaterThan(0)
    expect(screen.getAllByText('Not asked: another reason').length).toBeGreaterThan(0)
    expect(screen.getAllByRole('link', { name: 'SQL query' })[0]).toHaveAttribute(
      'href',
      '/findings/a%2Fb'
    )
  })

  it('names the model where the reason is about the model', async () => {
    serve({
      [base]: aiCheck(),
      [`${base}/unanswered?page=1&per_page=25`]: {
        data: [
          {
            ...{ finding_id: 'a', title: 'SQL query', location: '', kind: 'code' },
            ...{ severity: 'high', outcome: 'failed', reason: 'model_unfit' },
          },
        ],
        ...{ total: 1, page: 1, per_page: 25 },
      },
    })
    show(<UnansweredPage id="c1" />)
    expect(
      (await screen.findAllByText(/The model model-1 often leaves out/)).length
    ).toBeGreaterThan(0)
  })

  it('is reached from the numbers of the work', async () => {
    serve({ [base]: aiCheck() })
    show(<AICheckPage id="c1" />)
    expect(
      await screen.findByRole('link', { name: 'Show those without an answer' })
    ).toHaveAttribute('href', '/ai-work/c1/unanswered')
  })
})
