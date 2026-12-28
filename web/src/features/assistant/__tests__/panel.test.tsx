import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'

const ID = '01a12aa1-8071-74f1-999a-9de298f5b787'
const get = vi.fn()
const post = vi.fn()
const del = vi.fn()
const csrfFetch = vi.fn()
const refreshSession = vi.fn()
vi.mock('@/lib/api/client', () => ({
  get: (...a: unknown[]) => get(...a),
  post: (...a: unknown[]) => post(...a),
  del: (...a: unknown[]) => del(...a),
  csrfFetch: (...a: unknown[]) => csrfFetch(...a),
  refreshSession: () => refreshSession(),
}))
let pathname = `/findings/${ID}`
let granted: string[] = []
vi.mock('@/lib/permissions/hooks', () => ({
  usePermissions: () => ({ can: (p: string) => granted.includes(p) }),
}))
let query = ''
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 'org-1' } }),
}))
let userId = 'user-1'
// Not the auth store: its user is empty on most page loads.
vi.mock('@/hooks/use-my-user-id', () => ({ useMyUserId: () => userId }))
vi.mock('next/navigation', () => ({
  usePathname: () => pathname,
  useSearchParams: () => new URLSearchParams(query),
  useRouter: () => ({ push: vi.fn(), prefetch: vi.fn() }),
}))

import { useEffect } from 'react'
import { SWRConfig, useSWRConfig } from 'swr'
import { bindEpochMutate } from '@/lib/swr-mutate'
import { SlaDueChip } from '@/features/sla/components/sla-due-chip'
import { Answer } from '../components/answer'
import { AssistantCorner } from '../components/assistant-corner'
import { AssistantProvider } from '../components/assistant-provider'
import type { AssistantMessage, AssistantStatus } from '../types'

/** The dashboard's cache, bound as tenant-epoch-boundary does. */
function Bind() {
  const { mutate } = useSWRConfig()
  useEffect(() => bindEpochMutate(mutate), [mutate])
  return null
}

function show(status: AssistantStatus) {
  get.mockImplementation(async (url: string) => {
    if (url.endsWith('/status')) return status
    throw new Error(`unexpected ${url}`)
  })
  return render(
    <SWRConfig value={{ provider: () => new Map() }}>
      <Bind />
      <AssistantProvider>
        <AssistantCorner />
      </AssistantProvider>
    </SWRConfig>
  )
}

function setWidth(px: number) {
  Object.defineProperty(window, 'innerWidth', { value: px, configurable: true, writable: true })
}

const message = (over: Partial<AssistantMessage>): AssistantMessage => ({
  id: 'm1',
  role: 'assistant',
  content: '',
  citations: [],
  steps: [],
  status: 'complete',
  unchecked_numbers: false,
  part_of_data: false,
  left_out: false,
  hidden: false,
  ai: true,
  created_at: '2026-12-22T00:00:00Z',
  ...over,
})

/** A stream the test writes to, as the API does. */
function stream() {
  let c!: ReadableStreamDefaultController<Uint8Array>
  const body = new ReadableStream<Uint8Array>({ start: (x) => void (c = x) })
  const enc = new TextEncoder()
  return {
    res: new Response(body, { headers: { 'content-type': 'text/event-stream' } }),
    send: (event: string, data: unknown) =>
      act(async () => c.enqueue(enc.encode(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`))),
    close: () => act(async () => c.close()),
  }
}

async function openPanel() {
  fireEvent.click(await screen.findByRole('button', { name: 'Ask' }))
  return screen.findByRole('region', { name: 'Ask' })
}

describe('assistant panel', () => {
  // The window's own file loads on demand: loaded here once, so no test waits for it.
  beforeAll(() => import('../components/assistant-surface'), 60_000)
  beforeEach(() => {
    setWidth(1440)
    granted = ['findings:read', 'assets:read']
    query = ''
    userId = 'user-1'
    sessionStorage.clear()
    pathname = `/findings/${ID}`
    post.mockImplementation(async (url: string) =>
      url.endsWith('/conversations') ? { id: ID } : undefined
    )
  })
  afterEach(() => {
    vi.useRealTimers()
    vi.clearAllMocks()
  })

  it('has no button while an administrator chose to leave it off', async () => {
    show({ enabled: false, reason: 'assistant_off', can_configure: true })
    await waitFor(() => expect(get).toHaveBeenCalled())
    await act(async () => {})
    expect(screen.queryByRole('button', { name: 'Ask' })).toBeNull()
  })

  it.each(['no_model', 'ai_off', 'assistant_off', 'no_ai_access'] as const)(
    'shows nothing to a member who cannot ask (%s)',
    async (reason) => {
      show({ enabled: false, reason, can_configure: false })
      await waitFor(() => expect(get).toHaveBeenCalled())
      await act(async () => {})
      expect(screen.queryByRole('button', { name: 'Ask' })).toBeNull()
    }
  )

  it.each([
    ['ai_off', 'AI is not set up yet', 'Set up AI', '/settings/ai'],
    ['assistant_off', 'Nobody can ask yet', 'Open the settings', '/settings/ai?tab=assistant'],
  ] as const)(
    'takes an administrator to the settings in one step (%s)',
    async (reason, text, link, href) => {
      show({ enabled: false, reason, can_configure: true, offer_setup: true })
      const panel = await openPanel()
      expect(panel.textContent).toContain(text)
      expect(within(panel).getByRole('link', { name: link }).getAttribute('href')).toBe(href)
      expect(within(panel).queryByRole('textbox')).toBeNull()
    }
  )

  it('says what is missing without a model, and offers the setting to who can change it', async () => {
    show({ enabled: false, reason: 'no_model', can_configure: true, offer_setup: true })
    const panel = await openPanel()
    expect(panel.textContent).toContain('No AI model is set up')
    expect(within(panel).getByRole('link', { name: 'Set up AI' }).getAttribute('href')).toBe(
      '/settings/ai'
    )
    expect(within(panel).queryByRole('textbox')).toBeNull()
  })

  it('asks a suggested question with the open record, shows each step, then the marked answer', async () => {
    const s = stream()
    csrfFetch.mockResolvedValue(s.res)
    show({ enabled: true, can_configure: false })
    const panel = await openPanel()
    fireEvent.click(
      within(panel).getByRole('button', { name: 'Why does this finding have its priority?' })
    )
    await waitFor(() => expect(csrfFetch).toHaveBeenCalled())
    const [url, init] = csrfFetch.mock.calls[0]
    expect(url).toBe(`/api/v1/assistant/conversations/${ID}/messages`)
    expect(JSON.parse(init.body)).toEqual({
      question: 'Why does this finding have its priority?',
      page: { type: 'finding', id: ID },
    })
    await s.send('tool', { tool: 'list_findings', rows: 12 })
    expect((await screen.findByTestId('assistant-steps')).textContent).toContain(
      'Read findings: 12'
    )
    expect(within(panel).getByRole('button', { name: 'Stop' })).toBeTruthy()

    await s.send(
      'answer',
      message({
        content: `Fix [[finding:${ID}]] first. <b>x</b> ![i](https://evil.example/i.png) [go](https://evil.example)`,
        citations: [{ type: 'finding', id: ID, label: 'Old TLS', href: `/findings/${ID}` }],
        unchecked_numbers: true,
      })
    )
    await s.send('done', {})
    await s.close()
    const answer = await screen.findByTestId('assistant-answer')
    const links = within(answer).getAllByRole('link')
    expect(links.map((l) => l.getAttribute('href'))).toEqual([`/findings/${ID}`])
    expect(answer.querySelector('img, b')).toBeNull()
    expect(within(answer).getByTestId('ai-answer').textContent).toBe('AI answer')
    expect(answer.textContent).toContain('Some numbers could not be checked.')
    expect(within(panel).getByRole('button', { name: 'Send' })).toBeTruthy()
  })

  it('refuses a citation address the API should never send', async () => {
    const s = stream()
    csrfFetch.mockResolvedValue(s.res)
    show({ enabled: true, can_configure: false })
    const panel = await openPanel()
    fireEvent.change(within(panel).getByRole('textbox'), { target: { value: 'q' } })
    fireEvent.click(within(panel).getByRole('button', { name: 'Send' }))
    await waitFor(() => expect(csrfFetch).toHaveBeenCalled())
    await s.send(
      'answer',
      message({
        content: '',
        status: 'partial',
        citations: [
          { type: 'finding', id: ID, label: 'a', href: '//evil.example' },
          { type: 'help', id: 'h', label: 'b', href: 'https://evil.example/' },
          { type: 'asset', id: ID, label: 'c', href: 'javascript:alert(1)' },
        ],
      })
    )
    const sources = await screen.findByTestId('assistant-sources')
    expect(within(sources).queryAllByRole('link')).toHaveLength(0)
  })

  it('stops the answer', async () => {
    const s = stream()
    csrfFetch.mockImplementation(async (_url: string, init: RequestInit) => {
      init.signal!.addEventListener('abort', () => void s.res.body?.cancel().catch(() => {}))
      return s.res
    })
    show({ enabled: true, can_configure: false })
    const panel = await openPanel()
    fireEvent.change(within(panel).getByRole('textbox'), { target: { value: 'q' } })
    fireEvent.keyDown(within(panel).getByRole('textbox'), { key: 'Enter' })
    await waitFor(() => expect(csrfFetch).toHaveBeenCalled())
    fireEvent.click(await within(panel).findByRole('button', { name: 'Stop' }))
    expect((csrfFetch.mock.calls[0][1] as RequestInit).signal!.aborted).toBe(true)
  })

  it('renews an outdated session once, and explains a refusal', async () => {
    csrfFetch.mockImplementation(async () =>
      Response.json({ code: 'permissions_stale' }, { status: 409 })
    )
    refreshSession.mockResolvedValue(true)
    show({ enabled: true, can_configure: false })
    const panel = await openPanel()
    const box = within(panel).getByRole('textbox')
    fireEvent.change(box, { target: { value: 'q' } })
    csrfFetch
      .mockResolvedValueOnce(Response.json({ code: 'permissions_stale' }, { status: 409 }))
      .mockResolvedValueOnce(Response.json({ code: 'ASSISTANT_LIMIT_REACHED' }, { status: 429 }))
    fireEvent.keyDown(box, { key: 'Enter' })
    await waitFor(() => expect(panel.textContent).toContain('You have reached your question limit'))
    expect(csrfFetch).toHaveBeenCalledTimes(2)
  })

  it('draws no link to a list with an answer that is hidden', () => {
    const { container } = render(
      <Answer
        message={message({
          hidden: true,
          content: 'Some are open.',
          steps: [{ tool: 'finding_stats', list: '/findings?state=open', total: 30 }],
        })}
      />
    )
    expect(screen.getByTestId('answer-hidden')).toBeTruthy()
    expect(container.querySelector('a')).toBeNull()
    expect(container.textContent).not.toContain('Some are open.')
  })

  it('reopens an earlier conversation, hides what is no longer readable, and deletes one', async () => {
    show({ enabled: true, can_configure: false })
    const panel = await openPanel()
    const conversation = {
      id: ID,
      title: 'What is open?',
      created_at: '',
      updated_at: '2026-12-22T00:00:00Z',
    }
    get.mockImplementation(async (url: string) =>
      url.includes('?limit=')
        ? { items: [conversation] }
        : {
            ...conversation,
            messages: [
              message({ id: 'q', role: 'user', content: 'What is open?', ai: false }),
              message({ hidden: true }),
            ],
          }
    )
    fireEvent.click(within(panel).getByRole('button', { name: 'Conversations' }))
    fireEvent.click(await within(panel).findByText('What is open?'))
    expect((await screen.findByTestId('answer-hidden')).textContent).toContain(
      'can no longer open some of the records'
    )
    expect(within(panel).queryByTestId('ai-answer')).toBeNull()

    fireEvent.click(within(panel).getByRole('button', { name: 'Conversations' }))
    fireEvent.click(await within(panel).findByRole('button', { name: 'Delete What is open?' }))
    fireEvent.click(
      within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Delete' })
    )
    await waitFor(() => expect(del).toHaveBeenCalledWith(`/api/v1/assistant/conversations/${ID}`))
  })

  it('opens and closes with the shortcut', async () => {
    show({ enabled: true, can_configure: false })
    await screen.findByRole('button', { name: 'Ask' })
    fireEvent.keyDown(document, { key: 'j', ctrlKey: true })
    const panel = await screen.findByRole('region', { name: 'Ask' })
    fireEvent.keyDown(within(panel).getByRole('textbox'), { key: 'Escape' })
    await waitFor(() => expect(screen.queryByRole('region')).toBeNull())
  })

  it('is a sheet on a phone', async () => {
    setWidth(390)
    show({ enabled: true, can_configure: false })
    fireEvent.click(await screen.findByRole('button', { name: 'Ask' }))
    expect(await screen.findByRole('dialog')).toBeTruthy()
    expect(screen.queryByRole('region', { name: 'Ask' })).toBeNull()
  })

  it('says when the answer covers part of the data or left findings out', async () => {
    const s = stream()
    csrfFetch.mockResolvedValue(s.res)
    show({ enabled: true, can_configure: false })
    const panel = await openPanel()
    fireEvent.change(within(panel).getByRole('textbox'), { target: { value: 'q' } })
    fireEvent.keyDown(within(panel).getByRole('textbox'), { key: 'Enter' })
    await waitFor(() => expect(csrfFetch).toHaveBeenCalled())
    await s.send('answer', message({ content: 'x', part_of_data: true, left_out: true }))
    const answer = await screen.findByTestId('assistant-answer')
    expect(answer.textContent).toContain('Some lists were longer than what was read.')
    expect(answer.textContent).toContain(
      'Informational findings and compliance checks may be left out, as on the Findings page.'
    )
  })

  it('keeps the reason under a refused question when the next one is asked', async () => {
    show({ enabled: true, can_configure: false })
    const panel = await openPanel()
    const box = within(panel).getByRole('textbox')
    const send = (q: string) => {
      fireEvent.change(box, { target: { value: q } })
      fireEvent.keyDown(box, { key: 'Enter' })
    }
    csrfFetch
      .mockResolvedValueOnce(Response.json({ code: 'ASSISTANT_BUDGET_USED' }, { status: 409 }))
      .mockResolvedValueOnce(Response.json({ code: 'ASSISTANT_LIMIT_REACHED' }, { status: 429 }))
    send('first one')
    await waitFor(() => expect(panel.textContent).toContain('AI budget is used up'))
    send('second one')
    await waitFor(() => expect(panel.textContent).toContain('reached your question limit'))
    expect(panel.textContent).toMatch(
      /first one.*AI budget is used up.*second one.*reached your question limit/
    )
  })

  it('offers questions for the page that the person can have answered', async () => {
    pathname = '/findings'
    granted = ['findings:read']
    show({ enabled: true, can_configure: false })
    const panel = await openPanel()
    const offered = within(panel)
      .getAllByRole('listitem')
      .map((li) => li.textContent)
    expect(offered.length).toBeGreaterThanOrEqual(3)
    expect(offered.length).toBeLessThanOrEqual(4)
    expect(panel.textContent).toContain('What do you want to know about your findings?')
    expect(offered).toContain('What should I fix first?')
    expect(offered).toContain('What is overdue?')
    expect(panel.textContent).toContain('It reads only what you can open')
  })

  const finding = (n: number, over = {}) => ({
    type: 'finding',
    id: `01a12aa1-8071-74f1-999a-9de298f5b78${n}`,
    label: `Old TLS ${n}`,
    href: `/findings/01a12aa1-8071-74f1-999a-9de298f5b78${n}`,
    severity: 'high',
    asset: `web-0${n}`,
    ...over,
  })
  const mark = (n: number) => `[[finding:01a12aa1-8071-74f1-999a-9de298f5b78${n}]]`
  const showAnswer = async (over: Partial<AssistantMessage>) => {
    get.mockReset()
    render(<Answer message={message(over)} />)
    return screen.findByTestId('assistant-answer')
  }

  it('links each source in the text by name and folds the list when all are linked', async () => {
    const answer = await showAnswer({
      content: `- ${mark(1)}\n- ${mark(2)}`,
      citations: [finding(1), finding(2)],
    })
    const links = within(answer).getAllByRole('link')
    expect(links).toHaveLength(2)
    expect(links[0].getAttribute('title')).toBe('Old TLS 1, web-01')
    expect(links[0].getAttribute('aria-label')).toBe('Old TLS 1, web-01')
    fireEvent.click(within(answer).getByRole('button', { name: '2 sources' }))
    const row = within(answer).getByTestId('assistant-sources').querySelectorAll('li')[0]
    expect(row.textContent).toContain('High')
    expect(row.textContent).toContain('web-01')
  })

  it('keeps the list open when a source is not linked in the text', async () => {
    const answer = await showAnswer({
      content: `See ${mark(1)} and Old TLS 2.`,
      citations: [finding(1), finding(2)],
    })
    expect(within(answer).getByTestId('assistant-sources').textContent).toContain('Old TLS 2')
    expect(within(answer).queryByRole('button', { name: /sources/ })).toBeNull()
  })

  it('folds the steps of a finished answer, except one that was refused', async () => {
    let answer = await showAnswer({
      content: 'x',
      steps: [{ tool: 'finding_stats' }, { tool: 'list_findings' }],
    })
    expect(answer.textContent).not.toContain('Read findings')
    fireEvent.click(within(answer).getByRole('button', { name: '2 steps' }))
    expect(answer.textContent).toContain('Read findings')
    cleanup()
    answer = await showAnswer({
      content: 'x',
      steps: [{ tool: 'list_findings', error: 'permission_denied' }],
    })
    expect(answer.textContent).toContain('Read findings: no access')
  })

  it.each([
    [{ part: true, read: 20, total: 30 }, 'Looked at 20 of 30 findings.'],
    [
      { part: true, read: 100, total: 10000, capped: true },
      'Looked at 100 of more than 10,000 findings.',
    ],
    [{ part: true, cut: true }, 'A result was too long to read whole.'],
    [{ part: true }, 'Some lists were longer than what was read.'],
  ])('says how much was read: %j', async (step, text) => {
    const answer = await showAnswer({
      content: 'x',
      part_of_data: true,
      steps: [{ tool: 'list_findings', ...step }],
    })
    expect(answer.textContent).toContain(text)
    expect(answer.textContent).not.toContain('Covers only part')
  })

  it('says at what time the limit ends, with the setting for an administrator', async () => {
    vi.setSystemTime(new Date(2026, 11, 22, 14, 50, 10))
    show({ enabled: true, can_configure: true })
    const panel = await openPanel()
    csrfFetch.mockResolvedValue(
      Response.json(
        { code: 'ASSISTANT_LIMIT_REACHED' },
        { status: 429, headers: { 'retry-after': '1780' } }
      )
    )
    const box = within(panel).getByRole('textbox')
    fireEvent.change(box, { target: { value: 'q' } })
    fireEvent.keyDown(box, { key: 'Enter' })
    await waitFor(() =>
      expect(panel.textContent).toMatch(/question limit.*You can ask again at 3:20\sPM\./)
    )
    expect(within(panel).getByRole('link', { name: 'Change the limit' }).getAttribute('href')).toBe(
      '/settings/ai?tab=assistant'
    )
  })

  it('closes the question box while the budget is used up, and keeps the conversation', async () => {
    let status: AssistantStatus = { enabled: true, can_configure: true }
    show(status)
    get.mockImplementation(async () => status)
    const panel = await openPanel()
    csrfFetch.mockImplementation(async () => {
      status = {
        enabled: false,
        reason: 'budget',
        can_configure: true,
        resets_at: '2027-01-01T00:00:00Z',
      }
      return Response.json({ code: 'ASSISTANT_BUDGET_USED' }, { status: 409 })
    })
    const box = within(panel).getByRole('textbox')
    fireEvent.change(box, { target: { value: 'my question' } })
    fireEvent.keyDown(box, { key: 'Enter' })
    await waitFor(() => expect(within(panel).getByRole('textbox')).toHaveProperty('disabled', true))
    expect(within(panel).getByRole('textbox').getAttribute('placeholder')).toMatch(
      /It starts again on/
    )
    expect(panel.textContent).toContain('my question')
    expect(panel.textContent).toMatch(
      /budget is used up.*It starts again on (January 1|December 31)\./
    )
    expect(within(panel).getByRole('link', { name: 'AI limits' }).getAttribute('href')).toBe(
      '/settings/ai?tab=limits'
    )
  })

  const askQuestion = (panel: HTMLElement, q: string) => {
    const box = within(panel).getByRole('textbox')
    fireEvent.change(box, { target: { value: q } })
    fireEvent.keyDown(box, { key: 'Enter' })
  }

  it('sends the filter of the open list without typed text, and nothing once removed', async () => {
    pathname = '/findings'
    query = 'severity=critical,high&q=secret+project&sort=-severity'
    show({ enabled: true, can_configure: false })
    const panel = await openPanel()
    const line = within(panel).getByTestId('assistant-context')
    expect(line.textContent).toContain('Uses: Findings, 1 filter. The search text is not included')
    csrfFetch.mockImplementation(async () =>
      Response.json({ code: 'ASSISTANT_BUSY' }, { status: 429 })
    )
    askQuestion(panel, 'a')
    await waitFor(() => expect(csrfFetch).toHaveBeenCalledTimes(1))
    expect(JSON.parse(csrfFetch.mock.calls[0][1].body)).toEqual({
      question: 'a',
      filter: 'severity=critical%2Chigh',
    })
    await waitFor(() => expect(panel.textContent).toContain('Too many answers'))
    fireEvent.click(within(panel).getByRole('button', { name: 'Do not use this page' }))
    expect(panel.textContent).not.toContain('Uses:')
    askQuestion(panel, 'b')
    await waitFor(() => expect(csrfFetch).toHaveBeenCalledTimes(2))
    expect(JSON.parse(csrfFetch.mock.calls[1][1].body)).toEqual({ question: 'b' })
  })

  it.each([
    ['14 days and a half', 14.5],
    ['a day and a half', 1.5],
    ['late by two days and a half', -2.5],
  ])('tells the time left as the findings list does: %s', async (_name, days) => {
    // Both read the clock: a millisecond apart, 36 hours left can become 35.
    vi.setSystemTime(new Date(2026, 11, 22, 14, 50))
    const due = new Date(Date.now() + days * 86_400_000).toISOString()
    const answer = await showAnswer({ citations: [{ ...finding(1), row: true, due }] })
    const list = render(<SlaDueChip status="on_track" deadline={due} />).container
    const words = list.querySelector('[data-slot=sla-countdown]')!.lastChild!.textContent!
    expect(words).toMatch(/\d+ (day|hour)/)
    expect(within(answer).getByTestId('assistant-rows').textContent).toContain(words)
  })

  it('does not show a failed read as a read', async () => {
    const answer = await showAnswer({
      steps: [{ tool: 'get_finding', error: 'invalid_argument' }, { tool: 'finding_stats' }],
    })
    expect(answer.textContent).toContain('Read a finding: could not be read')
    expect(answer.textContent).toContain('Counted findings')
    expect(answer.textContent).not.toContain('Counted findings: could not be read')
  })

  it('names a missing permission and who can give it', async () => {
    const answer = render(
      <Answer
        message={message({
          steps: [{ tool: 'list_scans', error: 'permission_denied', needs: 'scans:read' }],
        })}
      />
    )
    expect(answer.container.textContent).toMatch(
      /You cannot open this.*You need the permission.*scans.*Ask an owner or administrator/i
    )
    expect(answer.container.textContent).not.toMatch(/scans:read|no scans|there are/i)
  })

  it('lists records with their own facts and the reason, and links the list behind the count', async () => {
    const answer = await showAnswer({
      content: 'Fix these first.',
      citations: [
        {
          ...finding(1),
          row: true,
          why: 'It is open to the internet.',
          due: new Date(Date.now() - 2.5 * 86_400_000).toISOString(),
        },
        { ...finding(2), row: true, why: 'x' },
      ],
      steps: [
        { tool: 'list_findings', read: 20, total: 30, part: true, list: '/findings?state=open' },
      ],
    })
    const rows = within(answer).getByTestId('assistant-rows').querySelectorAll('li')
    expect(rows[0].textContent).toMatch(
      /Old TLS 1.*2 days overdue.*High.*web-01.*It is open to the internet\./
    )
    expect(within(answer).queryByTestId('assistant-sources')).toBeNull()
    expect(
      within(answer)
        .getByRole('link', { name: 'Open all 30 findings in the list' })
        .getAttribute('href')
    ).toBe('/findings?state=open')
  })

  it.each([
    ['provider_error', false, 'The AI service did not answer', 'does not count'],
    ['provider_refused', false, 'The AI service refused this question', 'does not count'],
    ['timeout', false, 'The answer took too long', 'does not count'],
    ['unreadable_reply', false, 'answer was not usable', 'does not count'],
    ['too_many_steps', true, 'needs too many steps', 'counts against'],
    ['too_many_records', true, 'uses too many records', 'counts against'],
    ['access_changed', false, 'Your access changed', 'does not count'],
    ['no_ai_access', false, 'You cannot use AI yet', 'does not count'],
    ['session_ended', false, 'You are signed out', 'does not count'],
    ['nobody_knows_this', false, 'Something went wrong', 'does not count'],
  ])('has one card for %s', async (code, counted, title, counts) => {
    const s = stream()
    csrfFetch.mockResolvedValue(s.res)
    show({ enabled: true, can_configure: false })
    const panel = await openPanel()
    askQuestion(panel, 'my question')
    await waitFor(() => expect(csrfFetch).toHaveBeenCalled())
    await s.send('error', { code, counted })
    await s.send('answer', message({ status: 'failed' }))
    await s.send('done', {})
    await s.close()
    const card = await within(panel).findByTestId('assistant-card')
    expect(card.textContent).toContain(title)
    expect(card.textContent).toContain(counts)
    expect(within(panel).getAllByTestId('assistant-card')).toHaveLength(1)
    expect(panel.textContent).not.toContain(code)
    // Kept until it has an answer.
    expect(sessionStorage.getItem('assistant')).toContain('my question')
  })

  it.each([
    [false, 'Ask one of them for it: An Example.', null],
    [true, 'You cannot use AI yet', '/settings/ai/access'],
  ])(
    'taken off the list while the window is open (administrator: %s)',
    async (admin, says, href) => {
      show({ enabled: true, can_configure: admin })
      const panel = await openPanel()
      get.mockImplementation(async (url: string) => {
        if (url.endsWith('/me/ai-access')) return { role: 'none', ask: ['An Example'] }
        return { enabled: false, reason: 'no_ai_access', can_configure: admin }
      })
      post.mockRejectedValue(
        Object.assign(new Error('no'), { code: 'AI_ACCESS_REQUIRED', statusCode: 403 })
      )
      askQuestion(panel, 'my question')
      await waitFor(() => expect(panel.textContent).toContain(says))
      expect(within(panel).getAllByTestId('assistant-card')).toHaveLength(1)
      const link = within(panel).queryByRole('link', { name: 'Who can use AI' })
      expect(link?.getAttribute('href') ?? null).toBe(href)
      // Closed, it is gone with its button.
      fireEvent.click(within(panel).getByRole('button', { name: 'Close' }))
      await waitFor(() => expect(screen.queryByRole('region', { name: 'Ask' })).toBeNull())
      expect(screen.queryByRole('button', { name: 'Ask' })).toBeNull()
    }
  )

  it('keeps the question when the connection is lost, and asks it again', async () => {
    csrfFetch.mockRejectedValueOnce(new TypeError('Failed to fetch'))
    show({ enabled: true, can_configure: false })
    const panel = await openPanel()
    askQuestion(panel, 'my question')
    const card = await within(panel).findByTestId('assistant-card')
    expect(card.textContent).toContain('The connection was lost')
    expect(card.textContent).toContain('does not count')
    csrfFetch.mockResolvedValue(Response.json({ code: 'ASSISTANT_BUSY' }, { status: 429 }))
    fireEvent.click(within(card).getByRole('button', { name: 'Ask again' }))
    await waitFor(() => expect(csrfFetch).toHaveBeenCalledTimes(2))
    expect(JSON.parse(csrfFetch.mock.calls[1][1].body).question).toBe('my question')
  })

  it('waits for a just stopped answer to end instead of calling it a second one', async () => {
    csrfFetch
      .mockRejectedValueOnce(new TypeError('Failed to fetch'))
      .mockResolvedValueOnce(Response.json({ code: 'ASSISTANT_ANSWER_RUNNING' }, { status: 409 }))
      .mockResolvedValue(Response.json({ code: 'ASSISTANT_BUSY' }, { status: 429 }))
    show({ enabled: true, can_configure: false })
    const panel = await openPanel()
    askQuestion(panel, 'my question')
    fireEvent.click(
      within(await within(panel).findByTestId('assistant-card')).getByRole('button', {
        name: 'Ask again',
      })
    )
    await waitFor(() => expect(csrfFetch).toHaveBeenCalledTimes(3), { timeout: 3000 })
    await waitFor(() => expect(panel.textContent).toContain('Too many answers'))
    expect(panel.textContent).not.toContain('still being written')
  })

  it('has the question back after a reload, for the same person only', async () => {
    csrfFetch.mockRejectedValue(new TypeError('Failed to fetch'))
    const first = show({ enabled: true, can_configure: false })
    askQuestion(await openPanel(), 'my question')
    await screen.findByTestId('assistant-card')
    first.unmount()
    const load = async () => {
      get.mockImplementation(async (url: string) =>
        url.endsWith('/status') ? { enabled: true, can_configure: false } : { id: ID, messages: [] }
      )
      const view = render(
        <SWRConfig value={{ provider: () => new Map() }}>
          <AssistantProvider>
            <AssistantCorner />
          </AssistantProvider>
        </SWRConfig>
      )
      const box = within(await openPanel()).getByRole('textbox') as HTMLTextAreaElement
      await act(async () => {})
      return { view, value: box.value }
    }
    const again = await load()
    expect(again.value).toBe('my question')
    again.view.unmount()
    userId = 'user-2'
    expect((await load()).value).toBe('')
    expect(sessionStorage.getItem('assistant')).toBeNull()
  })

  it('brings the last question back with the up arrow', async () => {
    csrfFetch.mockResolvedValue(Response.json({ code: 'ASSISTANT_BUSY' }, { status: 429 }))
    show({ enabled: true, can_configure: false })
    const panel = await openPanel()
    askQuestion(panel, 'my question')
    await waitFor(() => expect(panel.textContent).toContain('Too many answers'))
    const box = within(panel).getByRole('textbox') as HTMLTextAreaElement
    fireEvent.keyDown(box, { key: 'ArrowUp' })
    expect(box.value).toBe('my question')
  })

  it('offers the wider search when nothing open matched', async () => {
    const onAsk = vi.fn()
    render(
      <Answer
        onAsk={onAsk}
        message={message({
          content: 'Nothing found in what you can open.',
          steps: [{ tool: 'list_findings', empty: true, list: '/findings?q=mail&state=open' }],
        })}
      />
    )
    fireEvent.click(screen.getByRole('button', { name: 'Look among the closed ones too' }))
    expect(onAsk).toHaveBeenCalledWith('Look among the closed ones too')
  })

  it('says one plain thing when the provider fails', async () => {
    const s = stream()
    csrfFetch.mockResolvedValue(s.res)
    show({ enabled: true, can_configure: false })
    const panel = await openPanel()
    fireEvent.change(within(panel).getByRole('textbox'), { target: { value: 'q' } })
    fireEvent.keyDown(within(panel).getByRole('textbox'), { key: 'Enter' })
    await waitFor(() => expect(csrfFetch).toHaveBeenCalled())
    await s.send('error', { code: 'provider_error' })
    await s.send('answer', message({ status: 'failed' }))
    await s.send('done', {})
    await s.close()
    await waitFor(() => expect(panel.textContent).toContain('The AI service did not answer'))
    expect(panel.textContent).not.toContain('No answer.')
  })
})
