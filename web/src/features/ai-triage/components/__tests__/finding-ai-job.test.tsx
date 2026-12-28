import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

let latest: Record<string, unknown> | null = null
const mutate = vi.fn()
const del = vi.fn()

vi.mock('@/features/ai-triage/api', () => ({
  useTriageResult: () => ({ data: latest, mutate }),
}))
vi.mock('@/hooks/use-websocket', () => ({ useTriageChannel: () => ({ isSubscribed: true }) }))
vi.mock('@/lib/api/client', () => ({ del: (...a: unknown[]) => del(...a) }))
vi.mock('@/context/permission-provider', () => ({
  usePermissionsSafe: () => ({ hasPermission: () => true }),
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
})
