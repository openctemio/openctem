import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'

import { ApiClientError } from '@/lib/api/error-handler'

const get = vi.fn()
const put = vi.fn()
const success = vi.fn()
const failure = vi.fn()
let perms: string[] = []

vi.mock('@/lib/api/client', () => ({
  get: (...a: unknown[]) => get(...a),
  put: (...a: unknown[]) => put(...a),
}))
vi.mock('sonner', () => ({
  toast: { success: (...a: unknown[]) => success(...a), error: (...a: unknown[]) => failure(...a) },
}))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => '/ai-work',
  useSearchParams: () => new URLSearchParams(window.location.search),
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', slug: 'acme', role: 'member' } }),
}))
vi.mock('@/context/permission-provider', () => ({
  usePermissionsSafe: () => ({ hasPermission: (p: string) => perms.includes(p) }),
}))
vi.mock('@/lib/permissions', async (real) => ({
  ...(await real<typeof import('@/lib/permissions')>()),
  useCanMutate: () => perms.includes('findings:write'),
  usePermissions: () => ({
    can: (p: string) => perms.includes(p),
    hasPermission: (p: string) => perms.includes(p),
  }),
}))
vi.mock('@/components/layout', () => ({
  Main: ({ children }: { children: React.ReactNode }) => <main>{children}</main>,
}))

const { AIWorkListPage } = await import('../work-list-page')

const URL_ = '/api/v1/findings/ai-triage/requests'
const question = (id: string, over: object = {}) => ({
  kind: 'question',
  id: `run-${id}`,
  state: 'differs_scanner',
  needs_look: true,
  findings: 1,
  finding: { id, title: `Finding ${id}`, severity: 'high', location: `${id}.example.com` },
  asked_at: '2026-12-26T01:00:00Z',
  ...over,
})
let groups: Record<string, unknown[]> = {}
let counts = { needs_look: 0, working: 0, finished: 0 }

beforeAll(() => {
  Element.prototype.scrollIntoView ??= () => {}
})
beforeEach(() => {
  vi.clearAllMocks()
  window.history.replaceState(null, '', '/ai-work')
  perms = ['findings:read', 'findings:write', 'ai_triage:trigger']
  groups = {}
  counts = { needs_look: 0, working: 0, finished: 0 }
  put.mockResolvedValue({ name: 'An', at: '2026-12-26T02:00:00Z' })
  get.mockImplementation(async (url: string) => {
    const [path, query] = url.split('?')
    if (path !== URL_) throw new Error(`no route ${url}`)
    const data = groups[new URLSearchParams(query).get('group') ?? ''] ?? []
    return { data, counts, total: data.length, page: 1, per_page: 25 }
  })
})
const show = () =>
  render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
      <AIWorkListPage />
    </SWRConfig>
  )

// server/docs/specs/ai-question-results.md, R5, R7, R11
describe('what a person asked the AI', () => {
  it('says the answer in words, never a state, with its reason', async () => {
    counts = { needs_look: 2, working: 3, finished: 0 }
    groups.needs_look = [
      question('a', { verdict: 'real', suggested_severity: 'critical', reason: 'Open to all' }),
      question('b', { verdict: 'likely_false_positive', reason: '<b>patched</b>' }),
    ]
    show()
    expect(await screen.findByText('Should be Critical, not High')).toBeInTheDocument()
    expect(screen.getByText('Probably a false alarm')).toBeInTheDocument()
    // The text of the AI is text, never markup.
    expect(screen.getByText('<b>patched</b>')).toBeInTheDocument()
    expect(screen.queryByText(/differs/i)).toBeNull()
    expect(screen.getByRole('link', { name: 'Finding a' })).toHaveAttribute('href', '/findings/a')
    expect(screen.getByRole('tab', { name: /Waiting and working\s*3/ })).toBeInTheDocument()
  })

  it('keeping one names the answer that was read, and reads the list again', async () => {
    counts = { needs_look: 1, working: 0, finished: 0 }
    groups.needs_look = [question('a', { verdict: 'likely_false_positive' })]
    show()
    const button = await screen.findByRole('button', { name: 'Keep it as it is: Finding a' })
    const reads = get.mock.calls.length
    await userEvent.click(button)
    expect(put).toHaveBeenCalledWith('/api/v1/findings/a/ai-triage/look', { answer_id: 'run-a' })
    await waitFor(() => expect(get.mock.calls.length).toBeGreaterThan(reads))
    expect(success).toHaveBeenCalled()
  })

  it('a newer answer meanwhile: nothing is kept, and the person is told', async () => {
    counts = { needs_look: 1, working: 0, finished: 0 }
    groups.needs_look = [question('a', { verdict: 'likely_false_positive' })]
    put.mockRejectedValue(new ApiClientError('x', 'AI_ANSWER_REPLACED', 409))
    show()
    await userEvent.click(await screen.findByRole('button', { name: /Keep it as it is/ }))
    await waitFor(() => expect(failure).toHaveBeenCalled())
    expect(success).not.toHaveBeenCalled()
  })

  it('who may not change findings has no button', async () => {
    perms = ['findings:read', 'ai_triage:trigger']
    counts = { needs_look: 1, working: 0, finished: 0 }
    groups.needs_look = [question('a', { verdict: 'likely_false_positive' })]
    show()
    expect(await screen.findByText('Probably a false alarm')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Keep it as it is/ })).toBeNull()
  })

  it('waiting: the place in the queue; on hold: why', async () => {
    window.history.replaceState(null, '', '/ai-work?tab=working')
    counts = { needs_look: 0, working: 2, finished: 0 }
    groups.working = [
      question('a', { state: 'waiting', needs_look: false, ahead: 4 }),
      question('b', { state: 'on_hold', needs_look: false, wait_reason: 'budget_exhausted' }),
    ]
    show()
    expect(await screen.findByText('4 ahead')).toBeInTheDocument()
    expect(screen.getByText('The tokens for this month are used up.')).toBeInTheDocument()
  })

  it('done: who kept it, what waits for approval, and why there is no answer', async () => {
    window.history.replaceState(null, '', '/ai-work?tab=finished')
    counts = { needs_look: 0, working: 0, finished: 3 }
    const done = (id: string, over: object) => question(id, { needs_look: false, ...over })
    groups.finished = [
      done('a', { state: 'looked', verdict: 'real', look: { name: 'Binh', at: '' } }),
      done('b', { state: 'waits_approval', verdict: 'likely_false_positive' }),
      done('c', { state: 'no_answer', error_code: 'provider_timeout' }),
    ]
    show()
    expect(await screen.findByText('Kept as it is by Binh')).toBeInTheDocument()
    expect(screen.getByText('Waits for approval')).toBeInTheDocument()
    const c = screen.getByRole('row', { name: /Finding c/ })
    expect(within(c).getByText('No answer')).toBeInTheDocument()
  })

  it('nothing to look at while the AI still works: says how much is left', async () => {
    counts = { needs_look: 0, working: 7, finished: 0 }
    show()
    expect(await screen.findByText('No answer needs your look')).toBeInTheDocument()
    expect(screen.getByText('The AI still has 7 findings to look at.')).toBeInTheDocument()
  })

  it('large checks are there for who may read them, and asked for only then', async () => {
    show()
    expect(await screen.findByText('No work given yet')).toBeInTheDocument()
    expect(screen.queryByRole('tab', { name: 'Large checks' })).toBeNull()
    window.history.replaceState(null, '', '/ai-work?tab=checks')
    show()
    await waitFor(() => expect(get.mock.calls.length).toBeGreaterThan(1))
    expect(get.mock.calls.every(([u]) => String(u).startsWith(URL_))).toBe(true)
  })
})
