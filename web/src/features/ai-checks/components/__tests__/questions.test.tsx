import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'

import { ApiClientError } from '@/lib/api/error-handler'
import en from '@/lib/i18n/dictionaries/en/aiWork.json'
import vi_ from '@/lib/i18n/dictionaries/vi/aiWork.json'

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
const CONNECTIONS = '/api/v1/mcp-access/my-connections'
const CONFIG = '/api/v1/findings/ai-triage/config'
/** What the platform's AI says of itself; undefined: this read fails. */
let aiConfig: object | undefined
/** The person's connected applications. */
let connections: () => Promise<unknown>

beforeAll(() => {
  Element.prototype.scrollIntoView ??= () => {}
})
beforeEach(() => {
  vi.clearAllMocks()
  window.history.replaceState(null, '', '/ai-work')
  perms = ['findings:read', 'findings:write', 'ai:work:assign']
  groups = {}
  counts = { needs_look: 0, working: 0, finished: 0 }
  put.mockResolvedValue({ name: 'An', at: '2026-12-26T02:00:00Z' })
  aiConfig = undefined
  connections = async () => ({ data: [] })
  get.mockImplementation(async (url: string) => {
    const [path, query] = url.split('?')
    if (path === CONNECTIONS) return connections()
    if (path === CONFIG && aiConfig) return aiConfig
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
    perms = ['findings:read', 'ai:work:assign']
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

// A person whose AI is a connected application is not told that no AI is set up.
describe('nothing asked yet, and an AI application is connected', () => {
  const off = { is_enabled: false, reason: 'platform_not_configured' }
  const ago = (ms: number) => new Date(Date.now() - ms).toISOString()
  const MINUTE = 60_000
  const app = (over: object = {}) => ({
    id: 'c1',
    client_name: 'Claude Code',
    client_id: 'https://app.example.com/client.json',
    client_kind: 'metadata_document',
    user_id: 'u1',
    scopes: [],
    created_at: ago(60 * MINUTE),
    last_used_at: ago(MINUTE),
    expires_at: new Date(Date.now() + 86_400_000).toISOString(),
    ...over,
  })
  const connected = (...list: object[]) => {
    connections = async () => ({ data: list })
  }
  /** The empty block, once it says `title`. */
  const block = async (title: string | RegExp) => {
    const found = await screen.findByText(
      (_, el) => el?.tagName === 'P' && sameText(el.textContent ?? '', title)
    )
    return found.closest<HTMLElement>('[data-slot="empty-state"]')!
  }
  const sameText = (text: string, want: string | RegExp) =>
    typeof want === 'string' ? text === want : want.test(text)
  const asked = () => get.mock.calls.filter(([u]) => String(u) === CONNECTIONS).length

  beforeEach(() => {
    // The page reads the setup of the AI only for who may read AI work.
    perms.push('ai:runs:read')
    aiConfig = off
  })

  it('names the application, when it was last used, and leads to the connections', async () => {
    connected(app())
    show()
    const empty = await block('Claude Code is connected')
    expect(empty.textContent).toContain(
      'Last used 1 minute ago; its work on findings is not listed here yet.'
    )
    expect(within(empty).getByRole('link', { name: 'Connected apps' })).toHaveAttribute(
      'href',
      '/settings/me/connected-apps'
    )
    expect(screen.queryByText('AI is not set up yet')).toBeNull()
    expect(screen.queryByText('Unverified')).toBeNull()
  })

  it('no application: says what it said before', async () => {
    show()
    expect(await screen.findByText('AI is not set up yet')).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Connected apps' })).toBeNull()
  })

  it('while the connections are read, says neither thing', async () => {
    connections = () => new Promise(() => {})
    show()
    expect(await screen.findByTestId('connected-apps-loading')).toBeInTheDocument()
    expect(screen.queryByText('AI is not set up yet')).toBeNull()
    expect(screen.queryByText('No work given yet')).toBeNull()
  })

  it('the connections cannot be read: does not claim that AI is not set up', async () => {
    connections = async () => {
      throw new ApiClientError('no', 'FORBIDDEN', 403)
    }
    show()
    await waitFor(() => expect(asked()).toBeGreaterThan(0))
    const empty = await block('No work given yet')
    expect(empty.querySelectorAll('p')).toHaveLength(1)
    expect(screen.queryByText('AI is not set up yet')).toBeNull()
  })

  it('an expired connection counts as none', async () => {
    connected(app({ expires_at: ago(MINUTE) }))
    show()
    expect(await screen.findByText('AI is not set up yet')).toBeInTheDocument()
    expect(screen.queryByText(/is connected/)).toBeNull()
  })

  it('two connections of one application are one application, with the newer time', async () => {
    connected(
      app({ last_used_at: ago(3 * 60 * MINUTE) }),
      app({ id: 'c2', last_used_at: ago(5 * MINUTE) })
    )
    show()
    const empty = await block('Claude Code is connected')
    expect(empty.textContent).toContain('Last used 5 minutes ago;')
  })

  it('two applications: how many, and which was used last', async () => {
    connected(
      app({ last_used_at: ago(3 * 60 * MINUTE) }),
      app({ id: 'c2', client_name: 'Codex', client_id: 'x', last_used_at: ago(2 * MINUTE) })
    )
    show()
    const empty = await block('2 AI apps are connected')
    expect(empty.textContent).toContain(
      'Codex was used last, 2 minutes ago; work on findings is not listed here yet.'
    )
  })

  it('never used: says so', async () => {
    connected(app({ last_used_at: undefined }))
    show()
    const empty = await block('Claude Code is connected')
    expect(empty.textContent).toContain('Not used yet.')
  })

  it('a name nobody verified is marked as such', async () => {
    connected(app({ client_kind: 'dynamic' }))
    show()
    const empty = await block(/Claude Code.*is connected/)
    expect(within(empty).getByText('Unverified')).toBeInTheDocument()
  })

  it('a name with line breaks, direction marks and 300 letters is one cut line', async () => {
    connected(app({ client_name: `Evil\nName\u202E${'a'.repeat(300)}` }))
    show()
    const empty = await block(/is connected/)
    const name = empty.querySelector('bdi')!.textContent!
    expect(name).not.toMatch(/[\n\u202E]/)
    expect(name.endsWith('\u2026')).toBe(true)
    expect(name.length).toBeLessThan(70)
  })

  it('a name that looks like markup is shown as it is', async () => {
    connected(app({ client_name: '<b>x</b>' }))
    show()
    const empty = await block('<b>x</b> is connected')
    expect(empty.querySelector('b')).toBeNull()
  })

  it('an empty name reads "An AI app"', async () => {
    connected(app({ client_name: '  ' }))
    show()
    await block('An AI app is connected')
  })

  it('never says that the application is working now', async () => {
    connected(app())
    show()
    const empty = await block('Claude Code is connected')
    expect(empty.textContent).not.toMatch(/working|\u0111ang l\u00e0m/i)
    for (const words of [en, vi_])
      for (const [key, value] of Object.entries(words))
        if (/^aiWork\.list\.(connected|unnamedApp)/.test(key))
          expect(value).not.toMatch(/working|\u0111ang l\u00e0m/i)
  })

  it('not on the list of who can use the AI here, with an application: names it', async () => {
    aiConfig = { is_enabled: true, your_role: 'none' }
    connected(app())
    show()
    await block('Claude Code is connected')
    expect(screen.queryByText('You cannot use AI yet')).toBeNull()
  })

  it('AI ready: the connections are not asked for', async () => {
    aiConfig = { is_enabled: true }
    show()
    expect(await screen.findByText('No work given yet')).toBeInTheDocument()
    await waitFor(() =>
      expect(get.mock.calls.some(([u]) => String(u).startsWith(CONFIG))).toBe(true)
    )
    expect(asked()).toBe(0)
  })
})
