import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { ApiClientError } from '@/lib/api/error-handler'
import { AITriageButton } from '../ai-triage-button'
import type { AIConfig } from '../../types'

// Radix Tooltip/Popover measure themselves on hover; jsdom has no
// ResizeObserver (without this the click tests fail at random).
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

let hasModule = true
let inCheck: Record<string, unknown> | undefined
let result: Record<string, unknown> | null = null
let config: Partial<AIConfig> | undefined
let perms: string[] = []
let lastInterval: number | undefined
let askedFor: string | null | undefined
let connected = false
let onData: ((e: unknown) => void) | undefined
const mutate = vi.fn()
const trigger = vi.fn()
const mutateConfig = vi.fn()
const toastError = vi.fn()
const toastInfo = vi.fn()

vi.mock('sonner', () => ({
  toast: {
    success: vi.fn(),
    error: (...a: unknown[]) => toastError(...a),
    info: (...a: unknown[]) => toastInfo(...a),
  },
}))
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({
  useHasModule: () => ({ hasModule, isLoading: false }),
}))
vi.mock('../../hooks/use-finding-in-check', () => ({ useFindingInCheck: () => inCheck }))
vi.mock('@/hooks/use-websocket', () => ({
  useTriageChannel: (_id: string, options?: { onData?: (e: unknown) => void }) => {
    onData = options?.onData
    return { isSubscribed: connected }
  },
}))
vi.mock('@/context/permission-provider', () => ({
  usePermissionsSafe: () => ({ hasPermission: (p: string) => perms.includes(p) }),
}))
vi.mock('../../api', () => ({
  useAIConfig: () => ({ data: config, isLoading: false, mutate: mutateConfig }),
  useRequestTriage: () => ({ trigger }),
  useTriageResult: (id: string | null, config?: { refreshInterval?: number }) => {
    askedFor = id
    lastInterval = config?.refreshInterval
    return { data: result, mutate }
  },
}))

describe('AITriageButton', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    hasModule = true
    inCheck = undefined
    result = null
    perms = ['ai_triage:read', 'ai_triage:trigger']
    config = { isEnabled: true }
    connected = false
  })

  // A press on a finding that a large work is still to ask would be a second
  // paid question.
  it('leads to the large work the finding is in instead of asking again', () => {
    inCheck = { at_it: false, state: 'waiting', check_id: 'c1' }
    render(<AITriageButton findingId="f1" />)
    expect(screen.getByRole('link', { name: 'Open AI work' })).toHaveAttribute(
      'href',
      '/ai-work/c1'
    )
    expect(screen.queryByRole('button')).toBeNull()
  })

  it.each([
    ['the work is not readable', ['ai_triage:read', 'ai_triage:trigger'], undefined],
    ['without ai_triage:read', ['ai_triage:trigger'], 'c1'],
  ])('says why it does not ask, without a link (%s)', async (_n, granted, check_id) => {
    perms = granted
    inCheck = { at_it: false, state: 'on_hold', reason: 'model_away', check_id }
    render(<AITriageButton findingId="f1" />)
    const button = screen.getByRole('button', { name: 'AI has it' })
    expect(button).toBeDisabled()
    expect(screen.queryByRole('link')).toBeNull()
    expect(trigger).not.toHaveBeenCalled()
  })

  it('renders nothing when the module is off', () => {
    hasModule = false
    const { container } = render(<AITriageButton findingId="f1" />)
    expect(container).toBeEmptyDOMElement()
  })

  it.each([
    ['not opted in', { isEnabled: false, reason: 'not_enabled' as const }],
    ['no platform provider', { isEnabled: false, reason: 'platform_not_configured' as const }],
    ['allowance used up', { isEnabled: false, reason: 'budget_exhausted' as const }],
    ['not on the list of who can use it', { isEnabled: true, yourRole: 'none' as const }],
  ])('renders nothing when the organization cannot use AI triage (%s)', (_n, cfg) => {
    config = cfg
    const { container } = render(<AITriageButton findingId="f1" />)
    expect(container).toBeEmptyDOMElement()
  })

  it('renders nothing without the ai_triage:trigger permission', () => {
    perms = ['ai_triage:read']
    const { container } = render(<AITriageButton findingId="f1" />)
    expect(container).toBeEmptyDOMElement()
  })

  it('starts an analysis when AI is available', async () => {
    trigger.mockResolvedValue({ jobId: 'j1', status: 'pending' })
    render(<AITriageButton findingId="f1" />)
    await userEvent.click(screen.getByRole('button', { name: /AI triage/ }))
    await waitFor(() => expect(trigger).toHaveBeenCalledWith({ mode: 'quick', again: false }))
  })

  it('says that it is on hold when the work that has the finding stands still', async () => {
    trigger.mockResolvedValue({ jobId: '', status: 'with_ai', unchanged: false, onHold: true })
    render(<AITriageButton findingId="f1" />)
    await userEvent.click(screen.getByRole('button', { name: /AI triage/ }))
    await waitFor(() =>
      expect(toastInfo).toHaveBeenCalledWith('Its AI work is on hold', { id: 'triage-f1' })
    )
  })

  it('says that AI already has it when a work took the finding first', async () => {
    trigger.mockResolvedValue({ jobId: '', status: 'with_ai', unchanged: false })
    render(<AITriageButton findingId="f1" />)
    await userEvent.click(screen.getByRole('button', { name: /AI triage/ }))
    await waitFor(() =>
      expect(toastInfo).toHaveBeenCalledWith('AI already has it', { id: 'triage-f1' })
    )
  })

  it('asks the model once more when a result is already shown', async () => {
    result = { status: 'completed', createdAt: new Date().toISOString() }
    trigger.mockResolvedValue({ jobId: 'j1', status: 'pending', unchanged: false })
    render(<AITriageButton findingId="f1" />)
    await userEvent.click(screen.getByRole('button', { name: /Re-analyze/ }))
    await waitFor(() => expect(trigger).toHaveBeenCalledWith({ mode: 'quick', again: true }))
  })

  it('names AI triage after a failure, and asks the model again', async () => {
    result = { status: 'failed', createdAt: new Date().toISOString() }
    trigger.mockResolvedValue({ jobId: 'j1', status: 'pending', unchanged: false })
    render(<AITriageButton findingId="f1" />)
    await userEvent.click(screen.getByRole('button', { name: 'Retry AI triage' }))
    await waitFor(() => expect(trigger).toHaveBeenCalledWith({ mode: 'quick', again: true }))
  })

  it('says so when nothing changed since the last analysis, and does not wait', async () => {
    trigger.mockResolvedValue({ jobId: 'j1', status: 'completed', unchanged: true })
    const done = vi.fn()
    const asked = vi.fn()
    render(<AITriageButton findingId="f1" onTriageCompleted={done} onTriageRequested={asked} />)
    await userEvent.click(screen.getByRole('button', { name: /AI triage/ }))
    await waitFor(() => expect(done).toHaveBeenCalled())
    expect(toastInfo).toHaveBeenCalledWith(
      'Nothing changed since the last analysis',
      expect.anything()
    )
    expect(asked).not.toHaveBeenCalled()
  })

  it.each(['pending', 'processing'])(
    'a run that is %s for an hour is still running, not offered again',
    async (status) => {
      result = { status, createdAt: new Date(Date.now() - 60 * 60 * 1000).toISOString() }
      render(<AITriageButton findingId="f1" />)
      expect(screen.getByRole('button')).toBeDisabled()
    }
  )

  it('asks no more often than the told waiting time allows', async () => {
    trigger.mockImplementation(async () => {
      result = { status: 'pending', waiting: { mine: true, aboutSeconds: 300 } }
      return { jobId: 'j1', status: 'pending', unchanged: false }
    })
    render(<AITriageButton findingId="f1" />)
    await userEvent.click(screen.getByRole('button', { name: /AI triage/ }))
    await waitFor(() => expect(lastInterval).toBe(50_000))
  })

  // research: a run that goes back to the line must not keep reading
  // "Analyzing": the event only says that something changed, the read says what.
  it('reads again on an event and shows what the read says', () => {
    result = { status: 'processing', createdAt: new Date().toISOString() }
    connected = true
    const { rerender } = render(<AITriageButton findingId="f1" />)
    expect(screen.getByRole('button', { name: /Analyzing/ })).toBeDisabled()
    onData?.({ type: 'ai.changed', id: 'f1' })
    expect(mutate).toHaveBeenCalled()
    result = { status: 'pending', createdAt: result.createdAt }
    rerender(<AITriageButton findingId="f1" />)
    expect(screen.getByRole('button', { name: /Queued/ })).toBeDisabled()
  })

  it('asks every 30 seconds also while the socket is connected', () => {
    result = { status: 'pending', createdAt: new Date().toISOString() }
    connected = true
    render(<AITriageButton findingId="f1" />)
    expect(lastInterval).toBe(30_000)
  })

  // The page came with an open status and the first read finds the run already
  // ended: the finding on screen is still old.
  it('says that a run ended which it only knew from the page', () => {
    const done = vi.fn()
    const button = () => (
      <AITriageButton findingId="f1" currentStatus="pending" onTriageCompleted={done} />
    )
    const { rerender } = render(button())
    result = { id: 'r1', status: 'completed', createdAt: new Date().toISOString() }
    rerender(button())
    rerender(button())
    expect(done).toHaveBeenCalledTimes(1)
  })

  it('reads nothing for an organization without AI triage', () => {
    hasModule = false
    render(<AITriageButton findingId="f1" />)
    expect(askedFor).toBeNull()
  })

  it('explains a refusal by the AI data policy and refreshes availability on AI_DISABLED', async () => {
    trigger.mockRejectedValueOnce(new ApiClientError('raw', 'AI_POLICY_RESTRICTED', 403))
    render(<AITriageButton findingId="f1" />)
    await userEvent.click(screen.getByRole('button', { name: /AI triage/ }))
    await waitFor(() =>
      expect(toastError).toHaveBeenCalledWith(
        'AI analysis did not start',
        expect.objectContaining({ description: expect.stringMatching(/AI data policy/) })
      )
    )
    expect(mutateConfig).not.toHaveBeenCalled()

    trigger.mockRejectedValueOnce(new ApiClientError('raw', 'AI_DISABLED', 403))
    await userEvent.click(screen.getByRole('button', { name: /AI triage/ }))
    await waitFor(() => expect(mutateConfig).toHaveBeenCalled())
    // The server's own text is never shown.
    for (const call of toastError.mock.calls) {
      expect(JSON.stringify(call)).not.toContain('raw')
    }
  })
})
