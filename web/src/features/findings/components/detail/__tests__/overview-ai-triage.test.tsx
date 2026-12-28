import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'
import type { FindingDetail } from '../../../types'

let perms: string[] = []
const get = vi.fn()
const post = vi.fn()
const put = vi.fn()

// Radix Tooltip measures itself; jsdom has no ResizeObserver.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

vi.mock('@/lib/api/client', () => ({
  get: (...a: unknown[]) => get(...a),
  post: (...a: unknown[]) => post(...a),
  put: (...a: unknown[]) => put(...a),
}))
const listen = vi.fn()
let aiModule = true
vi.mock('@/hooks/use-websocket', () => ({
  useTriageChannel: () => {
    listen()
    return { isSubscribed: false }
  },
}))
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({
  useHasModule: () => ({ hasModule: true, isLoading: false }),
  useModuleEnabled: () => aiModule,
}))
vi.mock('@/context/tenant-provider', () => ({
  useCurrentTenantId: () => 't1',
  useTenant: () => ({ currentTenant: { id: 't1', slug: 'acme', role: 'member' } }),
}))
vi.mock('@/lib/permissions', async (real) => ({
  ...(await real<typeof import('@/lib/permissions')>()),
  useCanMutate: () => perms.includes('findings:write'),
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
const { OverviewTab } = await import('../overview-tab')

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
      <FindingAIAnswer findingId="f1" severity="high" />
    </SWRConfig>
  )

describe('The AI answer on Overview', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    get.mockResolvedValue(triage)
  })

  it('whoever opens the finding reads it, and may keep the finding as it is', async () => {
    perms = ['findings:read', 'findings:write']
    get.mockImplementation(async (url: string) =>
      url.endsWith('/ai-triage')
        ? { ...triage, needs_look: true, given_by: { id: 'u', name: 'An' } }
        : { data: [] }
    )
    renderTab()
    expect(await screen.findByText('Reachable from the internet; patch this week.')).toBeVisible()
    expect(screen.getByText("An's AI")).toBeInTheDocument()
    expect(document.getElementById('ai-answer')).toHaveTextContent("The AI's answer")
    await userEvent.click(screen.getByRole('button', { name: 'Keep it as it is' }))
    expect(put).toHaveBeenCalledWith('/api/v1/findings/f1/ai-triage/look', { answer_id: 'tr1' })
  })

  it('says a differing severity in words, and shows the reasons and evidence on demand', async () => {
    perms = ['findings:read']
    get.mockImplementation(async (url: string) =>
      url.endsWith('/ai-triage')
        ? {
            ...triage,
            severity_assessment: 'critical',
            needs_look: true,
            answer: {
              verdict: 'real',
              why: '',
              reasons: [{ text: 'It answers 200', quote: 'HTTP/1.1 200 OK', field: 'evidence' }],
            },
          }
        : { data: [] }
    )
    renderTab()
    expect(await screen.findByText('Should be Critical, not High')).toBeVisible()
    expect(screen.getByText('It answers 200')).not.toBeVisible()
    await userEvent.click(screen.getByText('See why'))
    expect(screen.getByText('It answers 200')).toBeVisible()
    expect(screen.getByText('HTTP/1.1 200 OK')).toBeVisible()
  })

  it('says that nobody asked, and which automation did to whoever gets its name', async () => {
    perms = ['findings:read']
    get.mockResolvedValue({ ...triage, automatic: true })
    const { unmount } = renderTab()
    expect(await screen.findByText('Automatic')).toBeVisible()
    expect(screen.queryByText('What it was answered with')).toBeNull()
    unmount()
    get.mockResolvedValue({ ...triage, automatic: true, rule: { id: 'r1', name: 'Triage new' } })
    renderTab()
    expect(await screen.findByText('Automatic, by rule Triage new')).toBeVisible()
  })

  it('says who has kept it, and offers it no more', async () => {
    perms = ['findings:read', 'findings:write']
    get.mockImplementation(async (url: string) =>
      url.endsWith('/ai-triage')
        ? { ...triage, look: { name: 'Binh', at: '2026-09-02T00:00:00Z' } }
        : { data: [] }
    )
    renderTab()
    expect(await screen.findByText(/Kept as it is by Binh/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Keep it as it is' })).toBeNull()
  })

  it('comes from the AI triage endpoint and survives 25 newer activities', async () => {
    perms = ['ai_triage:read']
    renderTab()
    expect(await screen.findByText('Reachable from the internet; patch this week.')).toBeVisible()
    expect(screen.getByText('81 / 100')).toBeInTheDocument()
    expect(screen.getByText('20%')).toBeInTheDocument()
    expect(get).toHaveBeenCalledWith('/api/v1/findings/f1/ai-triage')
  })

  it('is not requested, and not shown, without ai_triage:read', async () => {
    perms = []
    renderTab()
    await new Promise((r) => setTimeout(r, 50))
    expect(get).not.toHaveBeenCalled()
    expect(screen.queryByText("The AI's answer")).toBeNull()
  })

  it('is not shown while the analysis has not completed', async () => {
    perms = ['ai_triage:read']
    get.mockResolvedValue({ ...triage, status: 'processing' })
    renderTab()
    await waitFor(() => expect(get).toHaveBeenCalled())
    expect(screen.queryByText("The AI's answer")).toBeNull()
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
      const line = await screen.findByText(/A newer AI triage failed on Sep 5.*refused the key/)
      const shown = screen.getByText(answer)
      expect(line.compareDocumentPosition(shown)).toBe(Node.DOCUMENT_POSITION_FOLLOWING)
      expect(screen.getByText(/^Sep 1/)).toBeVisible()
    })

    // server/docs/specs/ai-answer-settings.md, scenario 8
    it('says whose AI the shown answer was and what it was made with, not the newer try', async () => {
      perms = all
      const made = { product: 'v1', provider: 'claude', ceiling: 'internal', masked: [] }
      api({
        ...failed,
        given_by: { id: 'u2', name: 'Minh' },
        settings: { ...made, model: 'newer-model' },
        last_answer: {
          ...triage,
          given_by: { name: 'Lan' },
          settings: { ...made, model: 'model-of-the-answer' },
        },
      })
      renderTab()
      expect(await screen.findByText("Lan's AI")).toBeVisible()
      expect(screen.queryByText("Minh's AI")).toBeNull()
      await userEvent.click(screen.getByText('What it was answered with'))
      expect(screen.getByText('model-of-the-answer')).toBeVisible()
      expect(screen.queryByText('newer-model')).toBeNull()
    })

    it('says that AI triage failed when there is no earlier answer', async () => {
      perms = all
      api(failed)
      renderTab()
      expect(await screen.findByText(/^AI triage failed on Sep 5.*refused the key/)).toBeVisible()
      expect(screen.queryByText('Risk score')).toBeNull()
    })

    it('never shows a code it does not know', async () => {
      perms = all
      api({ ...failed, error_code: 'dial tcp 192.0.2.1' })
      renderTab()
      expect(await screen.findByText(/Something went wrong on our side/)).toBeVisible()
      expect(screen.queryByText(/dial tcp/)).toBeNull()
    })

    it('tries again from the line, and always asks the model', async () => {
      perms = all
      api({ ...failed, last_answer: triage })
      post.mockResolvedValue({ job_id: 'j1', status: 'pending' })
      renderTab()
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
      expect(await screen.findByText(answer)).toBeVisible()
      expect(screen.queryByText(/failed/)).toBeNull()
    })
  })
})

describe('A finding without the AI triage module', () => {
  it('follows no AI run', () => {
    listen.mockClear()
    aiModule = false
    render(
      <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
        <FindingAIAnswer findingId="f1" severity="high" />
      </SWRConfig>
    )
    expect(listen).not.toHaveBeenCalled()
    aiModule = true
  })
})

describe('The Details tab', () => {
  it('does not repeat the answer: it stands in one place', async () => {
    perms = ['findings:read', 'ai_triage:read']
    get.mockResolvedValue(triage)
    render(
      <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
        <OverviewTab finding={finding()} />
      </SWRConfig>
    )
    await new Promise((r) => setTimeout(r, 50))
    expect(screen.queryByText(triage.summary)).toBeNull()
  })
})
