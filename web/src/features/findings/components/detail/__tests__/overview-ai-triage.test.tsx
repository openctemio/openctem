import { describe, it, expect, vi, beforeEach } from 'vitest'
import { act, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'
import type { FindingDetail } from '../../../types'

let perms: string[] = []
const get = vi.fn()
const post = vi.fn()

// Radix Tooltip measures itself; jsdom has no ResizeObserver.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

vi.mock('@/lib/api/client', () => ({
  get: (...a: unknown[]) => get(...a),
  post: (...a: unknown[]) => post(...a),
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  useCanMutate: () => perms.includes('findings:severity'),
}))
vi.mock('@/hooks/use-websocket', () => ({ useTriageChannel: () => ({ isSubscribed: false }) }))
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({
  useHasModule: () => ({ hasModule: true, isLoading: false }),
  useModuleEnabled: () => true,
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', slug: 'acme', role: 'member' } }),
}))
vi.mock('@/context/permission-provider', () => ({
  usePermissionsSafe: () => ({ hasPermission: (p: string) => perms.includes(p) }),
}))
// The identity section has its own test; here it reads nothing.
vi.mock('../../../api/use-finding-issue-group', () => ({
  useFindingIssueGroup: () => ({ members: [], mutate: vi.fn() }),
  unlinkIssue: vi.fn(),
}))
vi.mock('../../../api/use-finding-identity', () => ({
  useFindingIdentity: () => ({
    identity: null,
    isLoading: false,
    error: undefined,
    mutate: vi.fn(),
  }),
}))
vi.mock('../../../api/use-finding-groups', () => ({ useRelatedCVEs: () => ({ data: undefined }) }))
// The "last seen in" line fetches receipts on its own (receipt-summary.test.tsx).
vi.mock('../../receipt-summary', () => ({ FindingLastSeenIn: () => null }))

const { FindingAIAnswer } = await import('../finding-ai-answer')
const { useAISeveritySuggestion } = await import('../../../hooks/use-ai-severity-suggestion')
const { useTriageResult } = await import('@/features/ai-triage/api')
const changeSeverity = vi.fn()
const scrollIntoView = vi.fn()
Element.prototype.scrollIntoView = scrollIntoView

function Answer({ finding: f }: { finding: FindingDetail }) {
  const { mutate } = useTriageResult(f.id)
  const suggestion = useAISeveritySuggestion(f.id, f.severity)
  return (
    <>
      <FindingAIAnswer
        finding={f}
        triage={{ severity: f.severity as never, changeSeverity }}
        suggestion={suggestion}
      />
      <button type="button" data-testid="read-again" onClick={() => void mutate()} />
    </>
  )
}

function finding(): FindingDetail {
  return {
    id: 'f1',
    title: 'x',
    description: 'd',
    severity: 'high',
    status: 'new',
    source: 'sast',
    assets: [],
    evidence: [],
    remediation: { description: '', steps: [], references: [], progress: 0 },
    relatedFindings: [],
    discoveredAt: '2026-05-07T00:00:00Z',
    createdAt: '2026-05-07T00:00:00Z',
    updatedAt: '2026-05-07T00:00:00Z',
    // 25 newer activities than any AI triage: the old source (page 1 of the
    // feed) would not contain the analysis.
    activities: Array.from({ length: 25 }, (_, i) => ({
      id: `a${i}`,
      type: 'comment',
      createdAt: '2026-10-01T00:00:00Z',
    })),
  } as unknown as FindingDetail
}

const triage = {
  id: 'tr1',
  finding_id: 'f1',
  status: 'completed',
  risk_score: 81,
  severity_assessment: 'high',
  false_positive_likelihood: 0.2,
  summary: 'Reachable from the internet; patch this week.',
  created_at: '2026-09-01T00:00:00Z',
  completed_at: '2026-09-01T00:01:00Z',
}

const renderTab = () =>
  render(
    <SWRConfig value={{ provider: () => new Map() }}>
      <Answer finding={finding()} />
    </SWRConfig>
  )

/** The block is one line until someone asks for the reasons. */
const openReasons = async () =>
  userEvent.click(await screen.findByRole('button', { name: 'Show reasons' }))

describe('Overview AI analysis', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    get.mockResolvedValue(triage)
  })

  it('comes from the AI triage endpoint and survives 25 newer activities', async () => {
    perms = ['ai_triage:read']
    renderTab()
    await openReasons()
    expect(
      (await screen.findAllByText('Reachable from the internet; patch this week.')).length
    ).toBeGreaterThan(0)
    expect(screen.getByText('81 / 100')).toBeInTheDocument()
    expect(screen.getByText('20%')).toBeInTheDocument()
    expect(get).toHaveBeenCalledWith('/api/v1/findings/f1/ai-triage')
  })

  it('is not requested, and not shown, without ai_triage:read', async () => {
    perms = []
    renderTab()
    await new Promise((r) => setTimeout(r, 50))
    expect(get).not.toHaveBeenCalled()
    expect(screen.queryByText('AI analysis')).toBeNull()
  })

  it('is one line until asked: the answer in words, the AI mark, "Show reasons"', async () => {
    perms = ['ai_triage:read']
    renderTab()
    const answer = await screen.findByText('Reachable from the internet; patch this week.')
    const line = answer.closest('[data-slot="ai-answer-line"]') as HTMLElement
    // 44 px plus the border: the proof of the fix stays above the fold.
    expect(line).toHaveClass('sm:h-11', 'sm:flex-nowrap')
    expect(within(line).getByTestId('ai-badge')).toBeInTheDocument()
    expect(screen.queryByText('Risk score')).toBeNull()
    await userEvent.click(within(line).getByRole('button', { name: 'Show reasons' }))
    expect(screen.getByText('Risk score')).toBeVisible()
    expect(within(line).getByRole('button', { name: 'Hide reasons' })).toBeInTheDocument()
  })

  it('says that the AI is working, and that the person may leave', async () => {
    perms = ['ai_triage:read']
    get.mockResolvedValue({ ...triage, status: 'processing' })
    renderTab()
    expect(await screen.findByRole('status')).toHaveTextContent('You can leave this page')
  })

  describe('when a run that was going ends', () => {
    const finish = async (before?: () => void) => {
      perms = ['ai_triage:read']
      get.mockResolvedValue({ ...triage, id: 'tr-run', status: 'processing' })
      renderTab()
      await screen.findByRole('status')
      before?.()
      get.mockResolvedValue({ ...triage, id: 'tr-run' })
      // The page reads the answer again when the run ends. A plain click event:
      // no pointer or key, so it is not the person acting.
      act(() => screen.getByTestId('read-again').click())
      await screen.findByText('Reachable from the internet; patch this week.')
    }

    it('brings the answer into view', async () => {
      await finish()
      expect(scrollIntoView).toHaveBeenCalled()
    })

    it('leaves the page where it is when the person moved on', async () => {
      await finish(() => void window.dispatchEvent(new Event('wheel')))
      expect(scrollIntoView).not.toHaveBeenCalled()
    })
  })

  describe('when the AI suggests another severity', () => {
    const differs = { ...triage, id: 'tr-differs', severity_assessment: 'medium' }
    const both = ['ai_triage:read', 'findings:severity']
    beforeEach(() => {
      window.localStorage.clear()
      changeSeverity.mockReset()
    })

    it('says so in words and changes it only through the normal act', async () => {
      perms = both
      get.mockResolvedValue(differs)
      renderTab()
      await openReasons()
      expect(
        (
          await screen.findAllByText(
            'The AI suggests Medium, the scanner says High. Nothing was changed.'
          )
        )[0]
      ).toBeVisible()
      await userEvent.click(screen.getByRole('button', { name: 'Change to Medium' }))
      expect(changeSeverity).toHaveBeenCalledWith('medium')
      expect(post).not.toHaveBeenCalled()
    })

    it('keeps the severity without asking the server for anything', async () => {
      perms = both
      get.mockResolvedValue(differs)
      renderTab()
      await openReasons()
      await userEvent.click(await screen.findByRole('button', { name: 'Keep High' }))
      expect(screen.queryByRole('button', { name: 'Change to Medium' })).toBeNull()
      expect(post).not.toHaveBeenCalled()
    })

    it('offers nothing to a reader who may not change the severity', async () => {
      perms = ['ai_triage:read']
      get.mockResolvedValue(differs)
      renderTab()
      await openReasons()
      await screen.findAllByText(/The AI suggests Medium/)
      expect(screen.queryByRole('button', { name: /Medium|High/ })).toBeNull()
    })
  })

  // server/docs/specs/ai-triage-failed-try.md
  describe('after a newer run', () => {
    const answer = 'Reachable from the internet; patch this week.'
    const failed = {
      id: 'tr2',
      status: 'failed',
      error_code: 'provider_auth_failed',
      created_at: '2026-09-05T00:00:00Z',
      completed_at: '2026-09-05T00:01:00Z',
    }
    /** The API: the newest run, and AI turned on. */
    const api = (latest: object) =>
      get.mockImplementation(async (url: string) =>
        url.endsWith('/config') ? { mode: 'platform', is_enabled: true } : latest
      )
    const all = ['ai_triage:read', 'ai_triage:trigger']

    it('keeps the last answer and says above it that the newer one failed and why', async () => {
      perms = all
      api({ ...failed, last_answer: triage })
      renderTab()
      await openReasons()
      const line = await screen.findByText(/A newer AI triage failed on Sep 5.*refused the key/)
      const shown = screen.getAllByText(answer).at(-1)!
      expect(line.compareDocumentPosition(shown)).toBe(Node.DOCUMENT_POSITION_FOLLOWING)
      expect(screen.getByText(/^Sep 1/)).toBeVisible()
    })

    it('says that AI triage failed when there is no earlier answer', async () => {
      perms = all
      api(failed)
      renderTab()
      await openReasons()
      expect(await screen.findByText(/^AI triage failed on Sep 5.*refused the key/)).toBeVisible()
      expect(screen.queryByText('Risk score')).toBeNull()
    })

    it('never shows a code it does not know', async () => {
      perms = all
      api({ ...failed, error_code: 'dial tcp 192.0.2.1' })
      renderTab()
      await openReasons()
      expect(await screen.findByText(/Something went wrong on our side/)).toBeVisible()
      expect(screen.queryByText(/dial tcp/)).toBeNull()
    })

    it('tries again from the line, and always asks the model', async () => {
      perms = all
      api({ ...failed, last_answer: triage })
      post.mockResolvedValue({ job_id: 'j1', status: 'pending' })
      renderTab()
      await openReasons()
      await userEvent.click(await screen.findByRole('button', { name: 'Try again' }))
      await waitFor(() =>
        expect(post).toHaveBeenCalledWith(
          '/api/v1/findings/f1/ai-triage',
          expect.objectContaining({ again: true })
        )
      )
    })

    it('shows a reader the reason without the button', async () => {
      perms = ['ai_triage:read']
      api({ ...failed, last_answer: triage })
      renderTab()
      await openReasons()
      expect(await screen.findByText(/refused the key/)).toBeVisible()
      expect(screen.queryByRole('button', { name: 'Try again' })).toBeNull()
    })

    it.each([
      ['waits', { ...failed, status: 'pending', error_code: undefined }],
      ['runs', { ...failed, status: 'processing', error_code: undefined }],
      ['was taken back', { ...failed, error_code: 'canceled' }],
      ['is answered by another', { ...failed, error_code: 'joined_other_run' }],
    ])('keeps the last answer and reports no failure when the newer one %s', async (_n, latest) => {
      perms = all
      api({ ...latest, last_answer: triage })
      renderTab()
      await openReasons()
      expect((await screen.findAllByText(answer)).length).toBeGreaterThan(0)
      expect(screen.queryByText(/failed/i)).toBeNull()
    })
  })
})
