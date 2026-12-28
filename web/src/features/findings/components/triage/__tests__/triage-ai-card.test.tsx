import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

let latest: Record<string, unknown> | null = null
let interval: number | undefined
vi.mock('@/features/ai-triage/api', () => ({
  useTriageResult: (_id: string | null, config?: { refreshInterval?: number }) => {
    // The read for the large work has its own rule, a function.
    if (typeof config?.refreshInterval !== 'function') interval = config?.refreshInterval
    return { data: latest, mutate: vi.fn() }
  },
  useAIConfig: () => ({ data: { isEnabled: true }, isLoading: false, mutate: vi.fn() }),
  useRequestTriage: () => ({ trigger: vi.fn() }),
}))
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({
  useModuleEnabled: () => true,
  useHasModule: () => ({ hasModule: true, isLoading: false }),
}))
vi.mock('@/hooks/use-websocket', () => ({ useTriageChannel: () => ({ isSubscribed: false }) }))
vi.mock('@/context/permission-provider', () => ({
  usePermissionsSafe: () => ({ hasPermission: () => true }),
}))

const { TriageAiCard } = await import('../triage-ai-card')
const show = () => render(<TriageAiCard findingId="f1" canRequest onApplyFalsePositive={vi.fn()} />)

const answer = {
  status: 'completed',
  summary: 'Probably a test fixture.',
  falsePositiveLikelihood: 0.9,
  createdAt: '2026-09-01T00:00:00Z',
}
const failed = {
  status: 'failed',
  errorCode: 'provider_auth_failed',
  createdAt: '2026-09-05T00:00:00Z',
}

// server/docs/specs/ai-triage-failed-try.md, as on the Overview tab
describe('TriageAiCard after a newer run', () => {
  beforeEach(() => {
    interval = undefined
  })

  it('keeps the last suggestion and says above it that the newer one failed and why', () => {
    latest = { ...failed, lastAnswer: answer }
    show()
    const line = screen.getByText(/A newer AI triage failed on Sep 5.*refused the key/)
    const shown = screen.getByText('Probably a test fixture.')
    expect(line.compareDocumentPosition(shown)).toBe(Node.DOCUMENT_POSITION_FOLLOWING)
    expect(screen.getByRole('button', { name: 'Try again' })).toBeEnabled()
    expect(screen.getByRole('button', { name: 'Apply suggestion' })).toBeEnabled()
  })

  it('without an earlier answer shows the failure and suggests nothing', () => {
    latest = failed
    show()
    expect(screen.getByText(/^AI triage failed on Sep 5/)).toBeVisible()
    expect(screen.queryByText(/^Suggests/)).toBeNull()
  })

  it('keeps the last suggestion while a newer run waits, and looks again', () => {
    latest = { status: 'pending', createdAt: '2026-09-05T00:00:00Z', lastAnswer: answer }
    show()
    expect(screen.getByText('Probably a test fixture.')).toBeVisible()
    expect(screen.queryByText(/failed/)).toBeNull()
    expect(interval).toBeGreaterThan(0)
  })

  it('does not look again once a run has ended', () => {
    latest = answer
    show()
    expect(interval).toBe(0)
  })
})
