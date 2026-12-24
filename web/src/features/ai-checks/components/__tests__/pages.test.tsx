import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { aiCheck, groupView, item } from '../../__tests__/fixtures'
import type { AICheck, CheckAction, GroupView } from '../../types'

const get = vi.fn()
const post = vi.fn()
const patch = vi.fn()
const push = vi.fn()
let search = ''

vi.mock('@/lib/api/client', () => ({
  get: (...a: unknown[]) => get(...a),
  post: (...a: unknown[]) => post(...a),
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
        filters: { verdict: '', reason: '', one: '', ...filters },
        page: 1,
        perPage: 25,
        pagination: { pageIndex: 0, pageSize: 25 },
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
const { StartCheckDialog } = await import('../start-check-dialog')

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

  it('shows no button the server does not allow', async () => {
    page({ state: 'running', actions: [] })
    await screen.findByText(/findings done/)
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
    page({ held: 'model_away', actions: ['reactivate', 'cancel'] })
    await screen.findByTestId('ai-check-notice')
    expect(screen.getAllByRole('button').map((b) => b.textContent)).toEqual(['End the work'])
  })

  it('ending asks first', async () => {
    page({ actions: ['cancel'] })
    post.mockResolvedValue(aiCheck({ state: 'stopped' }))
    await userEvent.click(await screen.findByRole('button', { name: 'End the work' }))
    expect(post).not.toHaveBeenCalled()
    const dialog = await screen.findByRole('alertdialog')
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

  it('somebody else only reads that it is not theirs', async () => {
    serve({ [base]: aiCheck({ ...review, actions: [] }), [`${base}/trial`]: trial })
    show(<AICheckPage id="c1" />)
    await screen.findByText(/Only the person who gave this work/)
    fireEvent.keyDown(document.body, { key: '1' })
    expect(post).not.toHaveBeenCalled()
  })

  it('the result runs only the kinds that passed, or that the person added', async () => {
    const kind = (k: string, says: string) => ({
      kind: k,
      judged: 10,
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
  const g = `${base}/groups/g1`
  const answer = { verdict: 'likely_false_positive', reasons: [] }
  const decide = { actions: ['decide'] as CheckAction[] }
  const page = (group: Partial<GroupView>, check: Partial<AICheck> = decide, more: Routes = {}) => {
    serve({
      [base]: aiCheck(check),
      [`${g}?per_page=100`]: groupView(group),
      [`${g}?per_page=100&one_by_one=true`]: groupView({ total: 0 }),
      [`${base}/findings/a`]: answer,
      [`${base}/findings/b`]: answer,
      ...more,
    })
    show(<GroupPage id="c1" groupKey="g1" />)
  }

  it('cannot be decided before every example is open', async () => {
    page({ sample: [item('a'), item('b')] })
    expect(await screen.findByText('Look at 1 more example before you decide.')).toBeInTheDocument()
    expect(button('Mark as false positive')).toBeDisabled()
    // Only the example on the screen is read: reading it counts as looked at.
    expect(get.mock.calls.some(([u]) => u === `${base}/findings/b`)).toBe(false)
    await userEvent.click(button('Next example'))
    await waitFor(() => expect(button('Mark as false positive')).toBeEnabled())
  })

  it('an example whose answer could not be read does not count', async () => {
    page({ sample: [item('a')] }, decide, {
      [`${base}/findings/a`]: () => Promise.reject(new Error('boom')),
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
    expect(screen.getByText('3 go to a second person for approval.')).toBeInTheDocument()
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

  it('serious findings go one by one: no decision before the evidence is there', async () => {
    search = 'one=1'
    let ready: (v: unknown) => void = () => {}
    page({ sample: [item('a')] }, decide, {
      [`${g}?per_page=100&one_by_one=true`]: groupView({
        total: 1,
        items: [item('a', { severity: 'critical' })],
      }),
      [`${base}/findings/a`]: () => new Promise((r) => (ready = r)),
    })
    await screen.findByText('Serious finding 1 of 1')
    fireEvent.keyDown(document.body, { key: '2' })
    expect(screen.queryByRole('dialog')).toBeNull()
    await act(async () => ready(answer))
    post.mockResolvedValue({ decide_now: 0, to_approval: 1, token: 't' })
    fireEvent.keyDown(document.body, { key: '2' })
    await screen.findByRole('dialog')
    await waitFor(() =>
      expect(post).toHaveBeenCalledWith(
        `${g}/preview`,
        expect.objectContaining({ finding_id: 'a', choice: 'false_positive' })
      )
    )
  })

  it('text from a finding or the model stays text', async () => {
    page({ check_name: '<img src=x onerror=alert(1)>', sample: [item('a')] }, decide, {
      [`${base}/findings/a`]: {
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
