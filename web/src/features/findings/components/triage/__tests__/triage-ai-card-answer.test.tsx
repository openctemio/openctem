import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'

let latest: Record<string, unknown> | null = null
vi.mock('@/features/ai-triage/api', () => ({
  useTriageResult: () => ({ data: latest, mutate: vi.fn() }),
  useAIConfig: () => ({ data: { isEnabled: true }, isLoading: false, mutate: vi.fn() }),
  useRequestTriage: () => ({ trigger: vi.fn() }),
}))
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({
  useModuleEnabled: () => true,
  useHasModule: () => ({ hasModule: true, isLoading: false }),
}))

const { TriageAiCard } = await import('../triage-ai-card')
const apply = vi.fn()
const show = (verdict: string, likelihood: number) => {
  latest = {
    status: 'completed',
    createdAt: '2026-09-01T00:00:00Z',
    summary: 'A login form.',
    falsePositiveLikelihood: likelihood,
    answer: {
      verdict,
      why: verdict === 'cannot_tell' ? 'no_evidence' : undefined,
      reasons: [{ text: 'It answers 302', quote: 'HTTP/1.1 302', field: 'x', from: 0, to: 12 }],
    },
  }
  render(<TriageAiCard findingId="f1" canRequest onApplyFalsePositive={apply} />)
}

// server/docs/specs/ai-check-findings.md, R24
describe('TriageAiCard with one of the three answers', () => {
  it('likely false positive: shows the evidence, and the person files the request', async () => {
    show('likely_false_positive', 0.2)
    expect(screen.getByText('Likely false positive')).toBeInTheDocument()
    expect(screen.getByText('HTTP/1.1 302')).toBeInTheDocument()
    expect(screen.getByText(/You write the reason/)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Apply suggestion' }))
    // The text of the AI never becomes the person's note.
    expect(apply.mock.calls).toEqual([[]])
  })

  it.each(['real', 'cannot_tell'])('%s: suggests no request, whatever the likelihood', (v) => {
    show(v, 0.9)
    expect(screen.queryByRole('button', { name: 'Apply suggestion' })).toBeNull()
    expect(screen.queryByText(/90%/)).toBeNull()
  })
})
