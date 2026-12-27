import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

let latest: Record<string, unknown> | null = null
const mutate = vi.fn()
const del = vi.fn()
let inCheck: Record<string, unknown> | undefined
let mayOpenWork = true

vi.mock('@/features/ai-triage/api', () => ({
  useTriageResult: () => ({ data: latest, mutate }),
}))
vi.mock('@/hooks/use-websocket', () => ({ useTriageChannel: () => ({ isSubscribed: true }) }))
vi.mock('../../hooks/use-finding-in-check', () => ({ useFindingInCheck: () => inCheck }))
vi.mock('@/lib/api/client', () => ({ del: (...a: unknown[]) => del(...a) }))
vi.mock('@/context/permission-provider', () => ({
  usePermissionsSafe: () => ({
    hasPermission: (p: string) => mayOpenWork || p !== 'ai_triage:read',
  }),
}))

const { FindingAiJob } = await import('../finding-ai-job')

const run = (status: string, waiting?: Record<string, unknown>) => ({
  status,
  createdAt: new Date(Date.now() - 2 * 60 * 1000).toISOString(),
  waiting,
})

// docs/specs/ai-work-queue.md: the finding says what the server knows about
// the AI's work on it.
describe('FindingAiJob', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    latest = null
    inCheck = undefined
    mayOpenWork = true
  })

  it('shows nothing without a run that waits or runs', () => {
    latest = run('completed')
    const { container } = render(<FindingAiJob findingId="f1" />)
    expect(container).toBeEmptyDOMElement()
  })

  it('shows the place in line, a rough time and since when, and takes it back', async () => {
    latest = run('pending', { mine: true, ahead: 3, aboutSeconds: 60 })
    del.mockResolvedValue({})
    render(<FindingAiJob findingId="f1" />)
    expect(screen.getByText('Waiting its turn')).toBeVisible()
    expect(screen.getByText('3 ahead')).toBeVisible()
    expect(screen.getByText('about 1 minute')).toBeVisible()
    expect(screen.getByText(/2 minutes ago/)).toBeVisible()
    expect(screen.getByText(/You can leave this page/)).toBeVisible()
    await userEvent.click(screen.getByRole('button', { name: 'Take back' }))
    await waitFor(() => expect(del).toHaveBeenCalledWith('/api/v1/findings/f1/ai-triage/request'))
    expect(mutate).toHaveBeenCalled()
  })

  it('shows no place and no time it was not told', () => {
    latest = run('pending', { mine: false })
    render(<FindingAiJob findingId="f1" />)
    expect(screen.getByText('Waiting its turn')).toBeVisible()
    expect(screen.queryByText(/ahead|about/)).toBeNull()
    expect(screen.queryByRole('button', { name: 'Take back' })).toBeNull()
  })

  it.each([
    ['paused', 'AI work is paused.'],
    ['budget_exhausted', 'The tokens for this month are used up.'],
    ['provider_away', 'The AI model does not answer.'],
  ])('says why it is on hold (%s)', (reason, text) => {
    latest = run('pending', { mine: true, reason })
    render(<FindingAiJob findingId="f1" />)
    expect(screen.getByText('On hold')).toBeVisible()
    expect(screen.getByText(text)).toBeVisible()
    expect(screen.getByRole('button', { name: 'Take back' })).toBeVisible()
  })

  it('keeps a reason it does not know to itself', () => {
    latest = run('pending', { mine: false, reason: 'something_new' })
    render(<FindingAiJob findingId="f1" />)
    expect(screen.getByText('On hold')).toBeVisible()
    expect(screen.queryByText(/something/)).toBeNull()
  })

  it('cannot be taken back while it is being asked', () => {
    latest = run('processing', { mine: true })
    render(<FindingAiJob findingId="f1" />)
    expect(screen.getByText('Working')).toBeVisible()
    expect(screen.queryByRole('button', { name: 'Take back' })).toBeNull()
  })

  it.each([
    [{ state: 'waiting' }, 'AI is waiting its turn', 'Nothing to do. It is asked by itself.'],
    [{ state: 'working' }, 'AI is looking at this finding', 'Nothing to do.'],
    [
      { state: 'on_hold', reason: 'model_away' },
      'AI is waiting: the model does not answer',
      'Nothing to do. It goes on by itself when the model answers again.',
    ],
    [
      { state: 'on_hold', reason: 'provider' },
      'AI is waiting: the AI provider refuses requests',
      'An administrator has to correct the AI settings. Administrators have been told.',
    ],
    [
      { state: 'on_hold', reason: 'budget' },
      'AI is waiting: the monthly AI limit is used up',
      'Nothing to do. It goes on next month, or sooner when the platform administrator raises the limit.',
    ],
    [
      { state: 'on_hold', reason: 'limit' },
      'AI has stopped: the work reached its cost limit',
      'Somebody has to raise the limit of the work, or end it.',
    ],
    [
      { state: 'on_hold', reason: 'person' },
      'AI is paused: a person paused the work',
      'Somebody has to continue the work.',
    ],
    [
      { state: 'on_hold', reason: 'not_allowed' },
      'AI has stopped: the work needs a person',
      'Somebody has to open the work and decide how it goes on.',
    ],
  ])('says who waits and whether somebody has to act (%o)', (at, title, text) => {
    inCheck = { at_it: false, ...at }
    render(<FindingAiJob findingId="f1" />)
    const notice = screen.getByRole('status')
    expect(notice).toHaveAttribute('data-slot', 'alert')
    expect(notice).toHaveTextContent(title)
    expect(notice).toHaveTextContent(text)
    expect(screen.getByText('Part of a large AI work.')).toBeVisible()
    expect(screen.queryByRole('link')).toBeNull()
    expect(screen.queryByRole('button', { name: 'Take back' })).toBeNull()
  })

  // The finding page's section list draws its rules and padding on its direct
  // children, which would take the notice's own border away.
  it.each([
    ['inside a large work', () => (inCheck = { at_it: false, state: 'waiting' })],
    ['with its own run', () => (latest = run('pending', { mine: false }))],
  ])('keeps the notice box inside the block the page lays out (%s)', (_n, set) => {
    set()
    const { container } = render(<FindingAiJob findingId="f1" />)
    expect(container.firstElementChild).not.toHaveAttribute('data-slot', 'alert')
    expect(container.firstElementChild?.firstElementChild).toHaveAttribute('data-slot', 'alert')
  })

  it('links the large work only for who may open it', () => {
    inCheck = { at_it: false, state: 'waiting', check_id: 'c1' }
    const view = render(<FindingAiJob findingId="f1" />)
    expect(screen.getByRole('link', { name: 'Open the work' })).toHaveAttribute(
      'href',
      '/ai-work/c1'
    )
    view.unmount()
    mayOpenWork = false
    render(<FindingAiJob findingId="f1" />)
    expect(screen.queryByRole('link')).toBeNull()
  })

  it('is not inside a large work when the server names no state', () => {
    inCheck = { at_it: false }
    const { container } = render(<FindingAiJob findingId="f1" />)
    expect(container).toBeEmptyDOMElement()
  })
})
