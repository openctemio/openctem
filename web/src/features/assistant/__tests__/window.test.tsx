import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

// The assistant's window and its button in the shell
// (server/docs/specs/in-product-assistant.md, R17, R21, R29).

const A = '01a12aa1-8071-74f1-999a-9de298f5b787'
const B = '01a12aa1-8071-74f1-999a-9de298f5b788'
const get = vi.fn()
const post = vi.fn()
const csrfFetch = vi.fn()
vi.mock('@/lib/api/client', () => ({
  get: (...a: unknown[]) => get(...a),
  post: (...a: unknown[]) => post(...a),
  del: vi.fn(),
  csrfFetch: (...a: unknown[]) => csrfFetch(...a),
  refreshSession: vi.fn(),
}))
let address = ''
vi.mock('@/lib/permissions/hooks', () => ({ usePermissions: () => ({ can: () => true }) }))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 'org-1' } }),
}))
vi.mock('@/hooks/use-my-user-id', () => ({ useMyUserId: () => 'user-1' }))
vi.mock('next/navigation', () => ({
  usePathname: () => address.split('?')[0],
  useSearchParams: () => new URLSearchParams(address.split('?')[1]),
  useRouter: () => ({ push: vi.fn(), prefetch: vi.fn() }),
}))

import { SWRConfig } from 'swr'
import { AssistantCorner } from '../components/assistant-corner'
import { AssistantProvider, useAskAbout } from '../components/assistant-provider'

/** A page or drawer that shows one record. */
function AskAbout({ id }: { id: string }) {
  const ask = useAskAbout('finding', id, 'Outdated TLS')
  return ask ? (
    <button type="button" onClick={ask}>
      Ask about this
    </button>
  ) : null
}

const cache = new Map()
const Shell = () => (
  <SWRConfig value={{ provider: () => cache }}>
    <AssistantProvider>
      <button type="button">On the page</button>
      <AskAbout id={B} />
      <AssistantCorner />
    </AssistantProvider>
  </SWRConfig>
)

/** Answers when the test says so. */
function answering() {
  let c!: ReadableStreamDefaultController<Uint8Array>
  const body = new ReadableStream<Uint8Array>({ start: (x) => void (c = x) })
  csrfFetch.mockResolvedValue(
    new Response(body, { headers: { 'content-type': 'text/event-stream' } })
  )
  const send = (event: string, data: unknown) =>
    c.enqueue(new TextEncoder().encode(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`))
  const end = (event: string, data: unknown) =>
    act(async () => {
      send(event, data)
      send('done', {})
      c.close()
    })
  return {
    answer: (content: string) =>
      end('answer', {
        id: 'm1',
        role: 'assistant',
        content,
        citations: [],
        steps: [],
        status: 'complete',
        created_at: '2026-12-22T00:00:00Z',
      }),
    fail: () => end('error', { code: 'provider_error', counted: false }),
  }
}

const theWindow = () => screen.queryByRole('region', { name: 'Ask' })
async function openWindow() {
  fireEvent.click(await screen.findByRole('button', { name: /^Ask(,|$)/ }))
  return screen.findByRole('region', { name: 'Ask' })
}
const box = (w: HTMLElement) => within(w).getByRole('textbox') as HTMLTextAreaElement
function ask(w: HTMLElement, question: string) {
  fireEvent.change(box(w), { target: { value: question } })
  fireEvent.keyDown(box(w), { key: 'Enter' })
}
const sent = (n: number) => JSON.parse((csrfFetch.mock.calls[n][1] as RequestInit).body as string)

describe('assistant window', () => {
  // The window's own file loads on demand: loaded here once, so no test waits for it.
  beforeAll(() => import('../components/assistant-surface'), 60_000)
  beforeEach(() => {
    Object.defineProperty(window, 'innerWidth', { value: 1440, configurable: true, writable: true })
    address = `/findings/${A}`
    cache.clear()
    sessionStorage.clear()
    localStorage.clear()
    get.mockResolvedValue({ enabled: true, can_configure: false })
    post.mockResolvedValue({ id: A })
  })
  afterEach(() => vi.clearAllMocks())

  it('asks nothing but the status before it is opened', async () => {
    render(<Shell />)
    await screen.findByRole('button', { name: 'Ask' })
    expect(get.mock.calls.map(([url]) => url)).toEqual(['/api/v1/assistant/status'])
    expect(theWindow()).toBeNull()
  })

  it('floats: no dialog, no dimming, the page stays usable, the button makes way', async () => {
    render(<Shell />)
    const w = await openWindow()
    expect(document.activeElement).toBe(box(w))
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(screen.getByRole('button', { name: 'On the page' })).toBeTruthy()
    expect(document.body.style.pointerEvents).not.toBe('none')
    expect(screen.queryByRole('button', { name: 'Ask' })).toBeNull()
  })

  it('closes with Escape while an answer is written; the answer goes on and the button says so', async () => {
    const s = answering()
    render(<Shell />)
    const w = await openWindow()
    ask(w, 'first')
    await waitFor(() => expect(csrfFetch).toHaveBeenCalled())
    fireEvent.change(box(w), { target: { value: 'half a questi' } })
    fireEvent.keyDown(box(w), { key: 'Escape' })
    expect(theWindow()).toBeNull()
    expect((csrfFetch.mock.calls[0][1] as RequestInit).signal!.aborted).toBe(false)
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Ask' }))

    await s.answer('There are 56.')
    expect(await screen.findByRole('button', { name: 'Ask, answer ready' })).toBeTruthy()
    const again = await openWindow()
    expect(again.textContent).toContain('There are 56.')
    expect(box(again).value).toBe('half a questi')
    fireEvent.click(within(again).getByRole('button', { name: 'Close' }))
    expect(await screen.findByRole('button', { name: 'Ask' })).toBeTruthy()
  })

  it('its label stays away when it closes, until the button is reached again', async () => {
    const user = userEvent.setup()
    render(<Shell />)
    fireEvent.keyDown(box(await openWindow()), { key: 'Escape' })
    const button = screen.getByRole('button', { name: 'Ask' })
    expect(document.activeElement).toBe(button)
    await act(() => new Promise((done) => setTimeout(done, 20)))
    expect(screen.queryByRole('tooltip')).toBeNull()

    await user.tab({ shift: true })
    await user.tab()
    expect(document.activeElement).toBe(button)
    expect((await screen.findByRole('tooltip')).textContent).toBe('Ask')
  })

  describe('while it closes', () => {
    /** The motion on its way out; it ends when the test says so. */
    let end = () => {}
    beforeEach(() => {
      const finished = new Promise<void>((done) => (end = done))
      HTMLElement.prototype.getAnimations = () => [{ finished }] as unknown as Animation[]
    })
    afterEach(() => {
      Reflect.deleteProperty(HTMLElement.prototype, 'getAnimations')
    })
    const leaving = () => document.querySelector<HTMLElement>('[data-slot="assistant-window"]')

    it('stays to be seen but takes no press and no focus, then it is gone', async () => {
      render(<Shell />)
      const w = await openWindow()
      fireEvent.keyDown(box(w), { key: 'Escape' })
      expect(leaving()).toBe(w)
      expect(w.dataset.state).toBe('closed')
      expect(w.hasAttribute('inert')).toBe(true)
      expect(theWindow()).toBeNull()
      expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Ask' }))
      await act(async () => end())
      expect(leaving()).toBeNull()
    })

    it('comes back as the same window, with the text being typed', async () => {
      render(<Shell />)
      const w = await openWindow()
      fireEvent.change(box(w), { target: { value: 'half a questi' } })
      fireEvent.keyDown(box(w), { key: 'Escape' })
      fireEvent.click(screen.getByRole('button', { name: 'Ask' }))
      await act(async () => end())
      expect(theWindow()).toBe(w)
      expect(w.hasAttribute('inert')).toBe(false)
      expect(box(w).value).toBe('half a questi')
      expect(document.activeElement).toBe(box(w))
    })
  })

  it('says on the button when the question got no answer', async () => {
    const s = answering()
    render(<Shell />)
    const w = await openWindow()
    ask(w, 'first')
    await waitFor(() => expect(csrfFetch).toHaveBeenCalled())
    fireEvent.keyDown(box(w), { key: 'Escape' })
    await s.fail()
    expect(await screen.findByRole('button', { name: 'Ask, no answer' })).toBeTruthy()
  })

  it('leaves Escape to the page while the focus is there, and keeps its own to itself', async () => {
    const page = vi.fn()
    const onKey = (e: KeyboardEvent) => void (e.defaultPrevented || page())
    window.addEventListener('keydown', onKey)
    render(<Shell />)
    const w = await openWindow()
    fireEvent.keyDown(screen.getByRole('button', { name: 'On the page' }), { key: 'Escape' })
    expect(theWindow()).toBe(w)
    expect(page).toHaveBeenCalledTimes(1)
    fireEvent.keyDown(box(w), { key: 'Escape' })
    expect(theWindow()).toBeNull()
    expect(page).toHaveBeenCalledTimes(1)
    window.removeEventListener('keydown', onKey)
  })

  it('keeps the focus when the pressed control goes away, so Escape still closes it', async () => {
    answering()
    render(<Shell />)
    const w = await openWindow()
    const press = (name: string) => {
      const button = within(w).getByRole('button', { name })
      button.focus()
      fireEvent.click(button)
    }
    press('Conversations')
    expect(w.contains(document.activeElement)).toBe(true)
    press('Back')
    expect(document.activeElement).toBe(box(w))
    press('Why does this finding have its priority?')
    expect(document.activeElement).toBe(box(w))
    fireEvent.keyDown(document.activeElement!, { key: 'Escape' })
    expect(theWindow()).toBeNull()
  })

  it('does not take the focus from the page when the shortcut closes it', async () => {
    render(<Shell />)
    await openWindow()
    const onPage = screen.getByRole('button', { name: 'On the page' })
    onPage.focus()
    fireEvent.keyDown(document, { key: 'j', ctrlKey: true })
    expect(theWindow()).toBeNull()
    expect(document.activeElement).toBe(onPage)
  })

  it('does not open under a dialog of the page', async () => {
    render(<Shell />)
    await screen.findByRole('button', { name: 'Ask' })
    const dialog = document.createElement('div')
    dialog.setAttribute('role', 'dialog')
    dialog.dataset.state = 'open'
    document.body.append(dialog)
    fireEvent.keyDown(document, { key: 'j', ctrlKey: true })
    dialog.remove()
    expect(theWindow()).toBeNull()
  })

  it('grows with one button and remembers it on this device', async () => {
    const view = render(<Shell />)
    let w = await openWindow()
    expect(w.style.width).toBe('400px')
    fireEvent.click(within(w).getByRole('button', { name: 'Larger' }))
    expect(w.style.width).toBe('720px')
    view.unmount()
    render(<Shell />)
    w = await openWindow()
    expect(w.style.width).toBe('720px')
    fireEvent.click(within(w).getByRole('button', { name: 'Smaller' }))
    expect(w.style.width).toBe('400px')
  })

  it('keeps the page it was opened on and offers the next one with one button', async () => {
    csrfFetch.mockImplementation(async () =>
      Response.json({ code: 'ASSISTANT_BUSY' }, { status: 429 })
    )
    const view = render(<Shell />)
    const w = await openWindow()
    const line = () => within(w).getByTestId('assistant-context')
    expect(line().textContent).toBe('Uses: This finding')

    address = `/findings/${B}`
    view.rerender(<Shell />)
    expect(theWindow()).toBe(w)
    expect(line().textContent).toContain('Uses: The earlier finding')
    ask(w, 'one')
    await waitFor(() => expect(csrfFetch).toHaveBeenCalledTimes(1))
    expect(sent(0).page).toEqual({ type: 'finding', id: A })
    await waitFor(() => expect(w.textContent).toContain('Too many answers'))

    fireEvent.click(within(line()).getByRole('button', { name: 'Use this page' }))
    expect(line().textContent).toBe('Uses: This finding')
    ask(w, 'two')
    await waitFor(() => expect(csrfFetch).toHaveBeenCalledTimes(2))
    expect(sent(1).page).toEqual({ type: 'finding', id: B })
  })

  it('starts with the page that is open when it is opened again', async () => {
    const view = render(<Shell />)
    const w = await openWindow()
    fireEvent.click(within(w).getByRole('button', { name: 'Close' }))
    address = `/sensors?sensor=${B}`
    view.rerender(<Shell />)
    const again = await openWindow()
    expect(within(again).getByTestId('assistant-context').textContent).toBe('Uses: This sensor')
  })

  it('asks about the record a page names: its name is shown, only type and id are sent', async () => {
    csrfFetch.mockImplementation(async () =>
      Response.json({ code: 'ASSISTANT_BUSY' }, { status: 429 })
    )
    address = '/findings'
    render(<Shell />)
    fireEvent.click(await screen.findByRole('button', { name: 'Ask about this' }))
    const w = await screen.findByRole('region', { name: 'Ask' })
    expect(within(w).getByTestId('assistant-context').textContent).toBe('Uses: Outdated TLS')
    expect(document.activeElement).toBe(box(w))
    ask(w, 'why')
    await waitFor(() => expect(csrfFetch).toHaveBeenCalledTimes(1))
    expect(sent(0)).toEqual({ question: 'why', page: { type: 'finding', id: B } })
  })

  it('offers no question about a record while nobody can ask', async () => {
    get.mockResolvedValue({
      enabled: false,
      reason: 'no_model',
      can_configure: true,
      offer_setup: true,
    })
    render(<Shell />)
    await waitFor(() => expect(get).toHaveBeenCalled())
    await act(async () => {})
    expect(screen.queryByRole('button', { name: /^Ask/ })).toBeNull()
  })

  it('offers the page again after it was taken away', async () => {
    render(<Shell />)
    const w = await openWindow()
    fireEvent.click(within(w).getByRole('button', { name: 'Do not use this page' }))
    expect(within(w).getByTestId('assistant-context').textContent).toBe('Use this page')
  })
})
