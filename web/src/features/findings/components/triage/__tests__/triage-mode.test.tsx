/**
 * Triage mode end to end in the DOM, with the API mocked at its request
 * functions: keys decide and move on, a decision is a conditional write on
 * the shown version, a 412 reloads instead of overwriting, false positive
 * opens the approval request (never a direct write), a finding someone else
 * changed is passed over, keys do nothing in fields, Exit returns to the
 * list, and moving on costs one read.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  act,
  within,
  cleanup,
  configure,
  fireEvent,
  render,
  screen,
  waitFor,
} from '@testing-library/react'

// Moving between findings renders the whole page: allow for a loaded runner.
configure({ asyncUtilTimeout: 4000 })
import type { ApiFinding } from '../../../api/finding-api.types'

const routerPush = vi.fn()
const routerBack = vi.fn()
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: routerPush, back: routerBack, replace: vi.fn() }),
  usePathname: () => '/findings/triage',
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn(), info: vi.fn() } }))
vi.mock('@/context/i18n-provider', () => ({
  useTranslation: () => ({
    t: (_k: string, fallback?: string, vars?: Record<string, unknown>) =>
      (fallback ?? _k).replace(/\{(\w+)\}/g, (_, v) => String(vars?.[v] ?? '')),
    locale: 'en',
  }),
}))
vi.mock('@/hooks/use-url-param', () => ({
  useUrlParams: () => new URLSearchParams(window.location.search),
  useUrlSettled: () => true,
}))
const allowed = new Set<string>()
vi.mock('@/lib/permissions', () => ({
  useCanMutate: (k: string) => allowed.has(k),
}))
vi.mock('@/components/layout', () => ({
  Main: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
}))
vi.mock('@/features/shared', () => ({
  SeverityBadge: ({ severity }: { severity: string }) => <span>{severity}</span>,
}))
vi.mock('@/features/sla/components/sla-status-badge', () => ({ SlaStatusBadge: () => null }))
vi.mock('../../priority-class-badge', () => ({ PriorityClassBadge: () => null }))
vi.mock('../../exploit-signals', () => ({ ExploitSignals: () => null }))
vi.mock('../../finding-status-badge', () => ({
  FindingStatusBadge: ({ status }: { status: string }) => <span>{status}</span>,
}))
vi.mock('../../detail/finding-evidence-items', () => ({ FindingEvidenceItems: () => null }))
vi.mock('../../../api/use-finding-evidence-items', () => ({
  useFindingEvidenceItems: () => ({ data: undefined, isLoading: false }),
}))
vi.mock('../../../api/use-quick-views', () => ({ refreshFindingQuickViews: vi.fn() }))
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({ useModuleEnabled: () => true }))
const aiResult: { current: unknown } = { current: undefined }
vi.mock('@/features/ai-triage/api', () => ({
  useTriageResult: () => ({ data: aiResult.current }),
}))
vi.mock('@/features/remediation-hub/components/add-findings-to-task-dialog', () => ({
  AddFindingsToTaskDialog: ({
    onDone,
    onOpenChange,
  }: {
    onDone: () => void
    onOpenChange: (o: boolean) => void
  }) => (
    <div role="dialog" aria-label="add to task">
      <button
        onClick={() => {
          onDone()
          onOpenChange(false)
        }}
      >
        add
      </button>
    </div>
  ),
}))
vi.mock('../../approval-dialog', () => ({
  ApprovalDialog: ({
    targetStatus,
    onSuccess,
    onOpenChange,
    initialJustification,
  }: {
    targetStatus: string
    onSuccess: (r: { single_person?: boolean; id?: string }) => void
    onOpenChange: (o: boolean) => void
    initialJustification?: string
  }) => (
    <div role="dialog" aria-label={`request ${targetStatus}`}>
      <p data-testid="prefill">{initialJustification ?? ''}</p>
      <button
        onClick={() => {
          onOpenChange(false)
          onSuccess({ single_person: false, id: '00000000-0000-4000-8000-0000000000aa' })
        }}
      >
        send request
      </button>
    </div>
  ),
}))
vi.mock('../../assignee-select', () => ({
  AssigneeSelect: ({ onChange }: { onChange: (u: { id: string; name: string }) => void }) => (
    <button onClick={() => onChange({ id: 'u-1', name: 'Ana' })}>assignee picker</button>
  ),
}))

// The finding reads, counted (the request budget).
const findings = new Map<string, ApiFinding>()
const detailReads: string[] = []
const reload = vi.fn()
vi.mock('../../../api/use-findings-api', async () => {
  const React = await import('react')
  return {
    findingDetailKey: (findingId: string) => `/api/v1/findings/${findingId}`,
    useFindingApi: (findingId: string | null) => {
      React.useEffect(() => {
        if (findingId) detailReads.push(findingId)
      }, [findingId])
      return {
        data: findingId ? findings.get(findingId) : undefined,
        error: findingId && !findings.has(findingId) ? notFound() : undefined,
        mutate: reload,
      }
    },
  }
})
async function notFoundError() {
  const { ApiClientError: E } = await import('@/lib/api/error-handler')
  return new E('not found', 'NOT_FOUND', 404)
}
let NotFound: Error | undefined
function notFound() {
  return NotFound ?? Object.assign(new (class extends Error {})('not found'), { statusCode: 404 })
}

const fetchTriageWindow = vi.fn()
const fetchTransitions = vi.fn()
const writeFindingStatus = vi.fn()
const writeFindingAssignee = vi.fn()
const cancelApproval = vi.fn()
const requestRetest = vi.fn()
vi.mock('../../../api/triage-api', () => ({
  fetchFinding: async (fid: string) => findings.get(fid),
  cancelApproval: (...a: unknown[]) => cancelApproval(...a),
  requestRetest: (...a: unknown[]) => requestRetest(...a),
  fetchTriageWindow: (...a: unknown[]) => fetchTriageWindow(...a),
  fetchTransitions: (...a: unknown[]) => fetchTransitions(...a),
  writeFindingStatus: (...a: unknown[]) => writeFindingStatus(...a),
  writeFindingAssignee: (...a: unknown[]) => writeFindingAssignee(...a),
}))

// What the server says about retesting each finding, and which it was asked for.
const retestState = new Map<string, { can_retest?: boolean; reason?: string }>()
const retestReads: string[] = []
vi.mock('../../../api/use-finding-retests', async (original) => ({
  ...(await original<typeof import('../../../api/use-finding-retests')>()),
  useFindingRetests: (findingId: string | null) => {
    if (findingId) retestReads.push(findingId)
    return { data: findingId ? (retestState.get(findingId) ?? { can_retest: true }) : undefined }
  },
}))

import { TriageMode } from '../triage-mode'
import { ApiClientError } from '@/lib/api/error-handler'

const id = (n: number) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`
function api(n: number, extra: Partial<ApiFinding> = {}): ApiFinding {
  return {
    id: id(n),
    title: `Finding ${n}`,
    status: 'new',
    severity: 'high',
    source: 'dast',
    row_version: 1,
    created_at: '2026-10-01T00:00:00Z',
    updated_at: '2026-10-01T00:00:00Z',
    tool_name: 'nuclei',
    rule_id: `rule-${n}`,
    ...extra,
  } as ApiFinding
}
function seed(count: number) {
  for (let n = 1; n <= count; n++) findings.set(id(n), api(n))
  fetchTriageWindow.mockImplementation(async (_q: string, page: number) => {
    const all = [...findings.values()].filter((f) => f.status === 'new')
    const rows = all.slice((page - 1) * 25, page * 25)
    return {
      items: rows.map((f) => ({ id: f.id, title: f.title, status: f.status, rowVersion: 1 })),
      total: all.length,
      lastPage: page * 25 >= all.length,
    }
  })
}
const press = (key: string, target: Element = document.body) =>
  act(() => {
    fireEvent.keyDown(target, { key })
  })

beforeEach(() => {
  vi.clearAllMocks()
  findings.clear()
  detailReads.length = 0
  sessionStorage.clear()
  allowed.clear()
  for (const k of [
    'PATCH /api/v1/findings/{id}/status',
    'POST /api/v1/findings/{id}/approvals',
    'POST /api/v1/findings/{id}/assign',
    'POST /api/v1/remediation/tasks',
    'POST /api/v1/findings/{id}/retests',
  ])
    allowed.add(k)
  window.history.replaceState(null, '', '/findings/triage?status=new')
  fetchTransitions.mockResolvedValue({
    status: 'new',
    transitions: [
      { to: 'confirmed', allowed: true, mode: 'direct' },
      { to: 'false_positive', allowed: true, mode: 'request' },
      { to: 'accepted', allowed: false, mode: 'request', blocked: [{ code: 'not_allowed_from' }] },
    ],
  })
  writeFindingStatus.mockImplementation(async (fid: string, body: { status: string }) => {
    const f = findings.get(fid)!
    findings.set(fid, { ...f, status: body.status as ApiFinding['status'], row_version: 2 })
    return findings.get(fid)
  })
  writeFindingAssignee.mockResolvedValue({})
  cancelApproval.mockResolvedValue({})
  requestRetest.mockResolvedValue({})
  retestState.clear()
  retestReads.length = 0
  aiResult.current = undefined
})

afterEach(() => cleanup())

async function ready(title = 'Finding 1') {
  render(<TriageMode />)
  await screen.findByRole('heading', { name: title })
}

describe('TriageMode', () => {
  it('shows the first finding of the queue with its position and a labelled decision region', async () => {
    seed(3)
    await ready()
    expect(fetchTriageWindow).toHaveBeenCalledWith('status=new', 1)
    expect(screen.getByTestId('triage-position')).toHaveTextContent('1 of 3')
    const region = screen.getByRole('region', { name: 'Decision' })
    for (const name of [/Confirm/, /Request false positive/, /Request risk acceptance/, /Skip/]) {
      expect(region.querySelector('button') && screen.getByRole('button', { name })).toBeTruthy()
    }
  })

  it('c confirms with If-Match on the shown version, then moves on by itself', async () => {
    seed(3)
    await ready()
    press('c')
    await screen.findByRole('heading', { name: 'Finding 2' })
    expect(writeFindingStatus).toHaveBeenCalledWith(id(1), { status: 'confirmed' }, 1)
    expect(screen.getByTestId('triage-position')).toHaveTextContent('2 of 3')
    expect(screen.getByTestId('triage-counts')).toHaveTextContent('1 decided')
    expect(screen.getByTestId('triage-counts-short')).toHaveTextContent(
      '1 decided, 0 sent, 0 skipped'
    )
  })

  it('a stale write (412) reloads the finding and stays on it', async () => {
    seed(2)
    writeFindingStatus.mockRejectedValueOnce(new ApiClientError('changed', 'FINDING_CHANGED', 412))
    await ready()
    press('c')
    await waitFor(() => expect(reload).toHaveBeenCalled())
    expect(screen.getByRole('heading', { name: 'Finding 1' })).toBeInTheDocument()
  })

  it('a move the lifecycle blocks is not written', async () => {
    seed(2)
    fetchTransitions.mockResolvedValue({
      status: 'new',
      transitions: [{ to: 'confirmed', allowed: false, blocked: [{ code: 'permission' }] }],
    })
    await ready()
    press('c')
    await waitFor(() => expect(fetchTransitions).toHaveBeenCalled())
    expect(writeFindingStatus).not.toHaveBeenCalled()
  })

  it('f opens the false positive request (never a status write) and the request moves on', async () => {
    seed(2)
    await ready()
    press('f')
    const dialog = await screen.findByRole('dialog', { name: 'request false_positive' })
    // Keys do nothing while the dialog is open.
    press('c', dialog)
    press('s')
    expect(writeFindingStatus).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('button', { name: 'send request' }))
    await screen.findByRole('heading', { name: 'Finding 2' })
    expect(screen.getByTestId('triage-counts')).toHaveTextContent('1 sent for approval')
  })

  it('a acceptance the lifecycle does not allow from new opens no dialog', async () => {
    seed(2)
    await ready()
    press('a')
    await waitFor(() => expect(fetchTransitions).toHaveBeenCalledWith(id(1)))
    const { toast } = await import('sonner')
    await waitFor(() => expect(toast.error).toHaveBeenCalled())
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(screen.getByRole('heading', { name: 'Finding 1' })).toBeInTheDocument()
  })

  it('without the status permission, c does nothing and the button is disabled', async () => {
    seed(2)
    allowed.delete('PATCH /api/v1/findings/{id}/status')
    await ready()
    expect(screen.getByRole('button', { name: /^Confirm/ })).toBeDisabled()
    press('c')
    expect(fetchTransitions).not.toHaveBeenCalled()
  })

  it('a pentest finding cannot be decided here', async () => {
    seed(1)
    findings.set(id(1), api(1, { source: 'pentest' }))
    await ready()
    expect(screen.getByRole('note')).toHaveTextContent(/own workflow/)
    press('c')
    press('f')
    expect(fetchTransitions).not.toHaveBeenCalled()
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('o assigns through the picker and moves on', async () => {
    seed(2)
    await ready()
    press('o')
    await screen.findByRole('heading', { name: 'Finding 2' })
    expect(writeFindingAssignee).toHaveBeenCalledWith(id(1), 'u-1', 1)
  })

  it('j / k move without deciding; s skips', async () => {
    seed(3)
    await ready()
    press('j')
    await screen.findByRole('heading', { name: 'Finding 2' })
    press('k')
    await screen.findByRole('heading', { name: 'Finding 1' })
    press('s')
    await screen.findByRole('heading', { name: 'Finding 2' })
    expect(screen.getByTestId('triage-counts')).toHaveTextContent('1 skipped')
  })

  it('keys typed into a field are not decisions', async () => {
    seed(2)
    await ready()
    const input = document.createElement('input')
    document.body.appendChild(input)
    press('c', input)
    press('s', input)
    expect(fetchTransitions).not.toHaveBeenCalled()
    expect(screen.getByRole('heading', { name: 'Finding 1' })).toBeInTheDocument()
    input.remove()
  })

  it('passes over a finding someone else changed, with a note', async () => {
    seed(3)
    findings.set(id(2), api(2, { status: 'confirmed', row_version: 4 }))
    // The window was read before the change: it still lists finding 2 as new.
    fetchTriageWindow.mockResolvedValueOnce({
      items: [1, 2, 3].map((n) => ({
        id: id(n),
        title: `Finding ${n}`,
        status: 'new',
        rowVersion: 1,
      })),
      total: 3,
      lastPage: true,
    })
    await ready()
    press('s')
    await screen.findByRole('heading', { name: 'Finding 3' })
    const { toast } = await import('sonner')
    expect(toast.info).toHaveBeenCalledWith(expect.stringMatching(/Changed by someone else/), {
      id: 'triage-passed-over',
    })
  })

  it('opened without a query it is the Needs triage queue of the button', async () => {
    window.history.replaceState(null, '', '/findings/triage')
    seed(1)
    await ready()
    expect(fetchTriageWindow).toHaveBeenCalledWith('status=new&informational=false', 1)
  })

  it('says why the finding has its priority and what fixes it', async () => {
    seed(1)
    findings.set(
      id(1),
      api(1, {
        priority_class: 'P1',
        priority_class_reason: 'high severity, reachable',
        remediation: { recommendation: 'Use Argon2id for stored passwords.' },
      } as Partial<ApiFinding>)
    )
    await ready()
    const why = document.querySelector('[data-slot="finding-why"]')
    expect(why).toHaveTextContent('High severity, reachable.')
    // The due date is a fact of its own here; the window would cost a read.
    expect(why?.querySelector('[data-slot="priority-class-sla"]')).toBeNull()
    expect(document.querySelector('[data-slot="finding-fix"]')).toHaveTextContent(
      'Use Argon2id for stored passwords.'
    )
  })

  it('moving on costs one read per finding', async () => {
    seed(6)
    await ready()
    for (let i = 0; i < 5; i++) press('j')
    await screen.findByRole('heading', { name: 'Finding 6' })
    expect(detailReads).toEqual([1, 2, 3, 4, 5, 6].map(id))
    expect(fetchTriageWindow).toHaveBeenCalledTimes(1)
  })

  it('reaching the end shows the queue is done', async () => {
    seed(1)
    await ready()
    press('c')
    expect(await screen.findByTestId('triage-done')).toHaveTextContent('Queue done')
  })

  it('Esc returns to the list it came from', async () => {
    seed(1)
    sessionStorage.setItem(
      'openctem.findings.triage',
      JSON.stringify({
        v: 1,
        query: 'status=new',
        returnTo: '/findings?severity=critical',
        fromList: false,
        viewKey: 'needs_triage',
        items: [],
        index: 0,
        outcomes: {},
        total: 0,
        exhausted: false,
      })
    )
    await ready()
    // The queue is named after the view it was started from.
    expect(screen.getByTestId('triage-top-bar')).toHaveTextContent('Needs triage')
    press('Escape')
    expect(routerPush).toHaveBeenCalledWith('/findings?severity=critical')
    expect(sessionStorage.getItem('openctem.findings.triage')).toBeNull()
  })

  it('a reload resumes the session where it was', async () => {
    seed(3)
    const { unmount } = render(<TriageMode />)
    await screen.findByRole('heading', { name: 'Finding 1' })
    press('s')
    await screen.findByRole('heading', { name: 'Finding 2' })
    unmount()
    render(<TriageMode />)
    await screen.findByRole('heading', { name: 'Finding 2' })
    expect(fetchTriageWindow).toHaveBeenCalledTimes(1)
  })
})

describe('TriageMode decisions, part 2', () => {
  it('m adds to a task and moves on', async () => {
    seed(2)
    await ready()
    press('m')
    fireEvent.click(await screen.findByRole('button', { name: 'add' }))
    await screen.findByRole('heading', { name: 'Finding 2' })
    expect(screen.getByTestId('triage-counts')).toHaveTextContent('1 decided')
  })

  it('r asks before it sends a retest, then moves on', async () => {
    seed(3)
    await ready()
    press('r')
    const question = await screen.findByRole('alertdialog', { name: 'Retest this finding now?' })
    expect(question).toHaveTextContent(/sends scan traffic to the finding's target now/)
    expect(requestRetest).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('button', { name: 'Send retest' }))
    await screen.findByRole('heading', { name: 'Finding 2' })
    expect(requestRetest).toHaveBeenCalledTimes(1)
    expect(requestRetest).toHaveBeenCalledWith(id(1))
  })

  it('cancelling the question sends nothing and stays on the finding', async () => {
    seed(2)
    await ready()
    fireEvent.click(screen.getByRole('button', { name: /Retest/ }))
    await screen.findByRole('alertdialog')
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument())
    expect(requestRetest).not.toHaveBeenCalled()
    expect(screen.getByRole('heading', { name: 'Finding 1' })).toBeInTheDocument()
  })

  it('Retest is off, with the reason, when there is nothing to retest', async () => {
    seed(2)
    // The API sends a code; the person reads the words the finding page uses.
    retestState.set(id(1), { can_retest: false, reason: 'reimport_to_verify' })
    const reason =
      'Imported from a scan report: import a newer report of the same scan to re-check it, or attach a retest check.'
    await ready()
    const button = screen.getByRole('button', { name: /Retest/ })
    expect(button).toBeDisabled()
    expect(button).toHaveAccessibleDescription(`Retest is off: ${reason}`)
    // The whole sentence is on screen, not one cut line inside the button.
    expect(screen.getByTestId('triage-retest-off')).toHaveTextContent(reason)
    expect(screen.getByTestId('triage-retest-off')).not.toHaveClass('truncate')
    press('r')
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument()
    expect(requestRetest).not.toHaveBeenCalled()
  })

  it('without findings:verify r does nothing and the retest state is not read', async () => {
    seed(1)
    allowed.delete('POST /api/v1/findings/{id}/retests')
    await ready()
    press('r')
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument()
    expect(requestRetest).not.toHaveBeenCalled()
    expect(retestReads).toEqual([])
  })

  it('u cancels a sent request (never deletes it) and shows the finding again', async () => {
    seed(2)
    await ready()
    press('f')
    fireEvent.click(await screen.findByRole('button', { name: 'send request' }))
    await screen.findByRole('heading', { name: 'Finding 2' })
    press('u')
    await screen.findByRole('heading', { name: 'Finding 1' })
    expect(cancelApproval).toHaveBeenCalledWith('00000000-0000-4000-8000-0000000000aa')
    expect(screen.getByTestId('triage-counts')).toHaveTextContent('0 sent for approval')
  })

  it('u gives an assignment back to the previous assignee on the current version', async () => {
    seed(2)
    await ready()
    press('o')
    await screen.findByRole('heading', { name: 'Finding 2' })
    findings.set(id(1), { ...findings.get(id(1))!, row_version: 7 })
    press('u')
    await screen.findByRole('heading', { name: 'Finding 1' })
    expect(writeFindingAssignee).toHaveBeenLastCalledWith(id(1), null, 7)
  })

  it('u on a confirm the lifecycle cannot reverse writes nothing and shows no red toast', async () => {
    seed(2)
    await ready()
    press('c')
    await screen.findByRole('heading', { name: 'Finding 2' })
    await waitFor(() => expect(screen.getByRole('button', { name: /^Undo last/ })).toBeDisabled())
    writeFindingStatus.mockClear()
    const { toast } = await import('sonner')
    vi.mocked(toast.error).mockClear()
    press('u')
    expect(toast.error).not.toHaveBeenCalled()
    expect(writeFindingStatus).not.toHaveBeenCalled()
    expect(screen.getByRole('heading', { name: 'Finding 2' })).toBeInTheDocument()
  })

  it('a confirm the lifecycle cannot reverse is never counted by Undo last', async () => {
    seed(2)
    await ready()
    press('c')
    await screen.findByRole('heading', { name: 'Finding 2' })
    // The way back (confirmed -> new) is not in the lifecycle: the entry
    // leaves the stack once that is read, before anyone presses u.
    await waitFor(() => expect(screen.getByRole('button', { name: /^Undo last/ })).toBeDisabled())
    expect(screen.getByRole('button', { name: /^Undo last/ })).toHaveTextContent('0 to undo')
  })

  it('u names the confirmed finding it cannot undo, and leaves the decision before it alone', async () => {
    seed(3)
    await ready()
    press('o')
    await screen.findByRole('heading', { name: 'Finding 2' })
    press('c')
    await screen.findByRole('heading', { name: 'Finding 3' })
    const button = screen.getByRole('button', { name: /^Undo last/ })
    await waitFor(() => expect(button).toHaveTextContent('1 to undo'))
    writeFindingAssignee.mockClear()
    const { toast } = await import('sonner')
    vi.mocked(toast.info).mockClear()

    press('u')
    await waitFor(() =>
      expect(vi.mocked(toast.info).mock.calls.at(-1)?.[0]).toBe(
        'Not undone: "Finding 2" stays Confirmed. Open the finding to change it.'
      )
    )
    expect(writeFindingAssignee).not.toHaveBeenCalled()
    expect(screen.getByRole('heading', { name: 'Finding 3' })).toBeInTheDocument()

    // The next press undoes the one before it.
    press('u')
    await screen.findByRole('heading', { name: 'Finding 1' })
    expect(writeFindingAssignee).toHaveBeenCalledTimes(1)
  })

  it('a confirm the lifecycle can reverse stays counted', async () => {
    fetchTransitions.mockResolvedValue({
      status: 'new',
      transitions: [
        { to: 'confirmed', allowed: true, mode: 'direct' },
        { to: 'new', allowed: true, mode: 'direct' },
      ],
    })
    seed(2)
    await ready()
    press('c')
    await screen.findByRole('heading', { name: 'Finding 2' })
    await waitFor(() => expect(fetchTransitions).toHaveBeenCalledTimes(2))
    expect(screen.getByRole('button', { name: /^Undo last/ })).toHaveTextContent('1 to undo')
  })

  it('u keeps at most ten decisions', async () => {
    seed(12)
    await ready()
    for (let i = 1; i <= 11; i++) {
      press('s')
      await screen.findByRole('heading', { name: `Finding ${i + 1}` })
    }
    expect(screen.getByRole('button', { name: /^Undo last/ })).toHaveTextContent('10 to undo')
  })

  it('Exit after decisions shows the receipt first', async () => {
    seed(2)
    await ready()
    press('c')
    await screen.findByRole('heading', { name: 'Finding 2' })
    press('Escape')
    expect(await screen.findByTestId('triage-receipt')).toHaveTextContent('Finding 1')
    expect(routerPush).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('button', { name: 'Back to the list' }))
    expect(routerPush).toHaveBeenCalledWith('/findings')
  })

  it('the AI suggestion only opens the request form, and the person writes the reason', async () => {
    seed(2)
    aiResult.current = {
      status: 'completed',
      summary: 'Probably a test fixture.',
      falsePositiveLikelihood: 0.9,
      falsePositiveReason: 'Test host only.',
    }
    await ready()
    fireEvent.click(screen.getByRole('button', { name: 'Apply suggestion' }))
    await screen.findByRole('dialog', { name: 'request false_positive' })
    expect(screen.getByTestId('prefill')).toBeEmptyDOMElement()
    expect(writeFindingStatus).not.toHaveBeenCalled()
  })

  it('lays the page out as on its boards: header actions, the finding, then its decision', async () => {
    seed(3)
    await ready()
    expect(screen.getByRole('heading', { level: 1, name: 'Triage' })).toBeInTheDocument()
    const header = screen.getByTestId('triage-header-actions')
    for (const name of [/^Undo last/, /^All keys$/, /^Exit$/]) {
      expect(within(header).getByRole('button', { name })).toBeVisible()
    }
    const finding = screen.getByRole('article')
    expect(within(finding).getByRole('button', { name: /^Evidence$/ })).toHaveAttribute(
      'aria-expanded',
      'false'
    )
    expect(within(finding).getByRole('button', { name: /^Full page$/ })).toBeVisible()
    const region = screen.getByRole('region', { name: 'Decision' })
    expect(within(region).getByRole('button', { name: /^Previous/ })).toBeDisabled()
    expect(within(region).getByRole('button', { name: /^Next/ })).toBeEnabled()
    // The finding comes before its decision in reading order (the phone shows them in that order).
    expect(finding.compareDocumentPosition(region) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    // Confirm is the one filled button.
    const filled = screen
      .getAllByRole('button')
      .filter((b) => b.getAttribute('data-variant') === 'default')
    expect(filled.map((b) => b.getAttribute('data-triage-action'))).toEqual(['confirm'])
  })

  it('the buttons do what their keys do: Evidence, Next, Previous', async () => {
    seed(3)
    await ready()
    const evidence = screen.getByRole('button', { name: /^Evidence$/ })
    fireEvent.click(evidence)
    expect(evidence).toHaveAttribute('aria-expanded', 'true')
    fireEvent.click(screen.getByRole('button', { name: /^Next/ }))
    await screen.findByRole('heading', { name: 'Finding 2' })
    fireEvent.click(screen.getByRole('button', { name: /^Previous/ }))
    await screen.findByRole('heading', { name: 'Finding 1' })
    expect(writeFindingStatus).not.toHaveBeenCalled()
  })

  it('says every decision, refusal and undo in one status region', async () => {
    seed(3)
    await ready()
    const said = () => document.querySelector('[data-slot="queue-announcer"]')?.textContent ?? ''
    press('c')
    await screen.findByRole('heading', { name: 'Finding 2' })
    expect(said()).toMatch(/^Confirmed: Finding 1\s?$/)
    press('s')
    await screen.findByRole('heading', { name: 'Finding 3' })
    expect(said()).toMatch(/^Skipped: Finding 2\s?$/)
    press('u')
    await screen.findByRole('heading', { name: 'Finding 2' })
    expect(said()).toMatch(/^Undone: Finding 2\s?$/)
    // A refusal: the lifecycle does not allow acceptance from new (the toast's sentence).
    press('a')
    const { toast } = await import('sonner')
    await waitFor(() => expect(toast.error).toHaveBeenCalled())
    const refusal = vi.mocked(toast.error).mock.calls.at(-1)?.[0]
    expect(said().trim()).toBe(String(refusal).trim())
    expect(
      screen.getAllByRole('status').filter((n) => n.dataset.slot === 'queue-announcer')
    ).toHaveLength(1)
  })

  it('a queue that cannot be read shows its error and Retry only: no decision, no empty queue', async () => {
    fetchTriageWindow.mockRejectedValue(new Error('internal error'))
    render(<TriageMode />)
    expect(await screen.findByRole('button', { name: /Retry/ })).toBeInTheDocument()
    expect(screen.queryByRole('region', { name: 'Decision' })).toBeNull()
    expect(screen.queryByTestId('triage-queue')).toBeNull()
    // Neither "0 in the queue" nor "0 decided": nobody knows how long it is.
    expect(document.body.textContent).not.toMatch(/\b0\b/)
    expect(
      screen.getAllByRole('button').filter((b) => b.getAttribute('data-variant') === 'default')
    ).toHaveLength(0)
  })

  it('a phone has Previous, Skip and Confirm in one bar; the other decisions are folded; the counts stay in the status line', async () => {
    const width = window.innerWidth
    Object.defineProperty(window, 'innerWidth', { configurable: true, value: 390 })
    try {
      seed(3)
      await ready()
      const bar = screen.getByRole('region', { name: 'Confirm, skip or go back' })
      const confirm = within(bar).getByRole('button', { name: 'Confirm, a real issue' })
      expect(confirm).toHaveAttribute('data-variant', 'default')
      expect(within(bar).getByRole('button', { name: 'Skip' })).toBeEnabled()
      expect(within(bar).getByRole('button', { name: 'Previous' })).toBeDisabled()
      expect(screen.getAllByRole('button', { name: /^Confirm/ })).toHaveLength(1)
      // The other decisions are folded under one row until asked for.
      const region = screen.getByRole('region', { name: 'Decision' })
      const fold = within(region).getByRole('button', { name: /^Other decisions/ })
      expect(fold).toHaveAttribute('aria-expanded', 'false')
      expect(within(region).queryByRole('button', { name: /^Request false positive/ })).toBeNull()
      fireEvent.click(fold)
      expect(within(region).getByRole('button', { name: /^Request false positive/ })).toBeVisible()
      // No queue list on the page: the queue opens on demand.
      expect(screen.queryByTestId('triage-queue')).toBeNull()
      // The item first, its folded decisions next, the bar last.
      const finding = screen.getByRole('article')
      expect(
        finding.compareDocumentPosition(region) & Node.DOCUMENT_POSITION_FOLLOWING
      ).toBeTruthy()
      expect(region.compareDocumentPosition(bar) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
      fireEvent.click(within(bar).getByRole('button', { name: 'Skip' }))
      await screen.findByRole('heading', { name: 'Finding 2' })
      fireEvent.click(confirm)
      await screen.findByRole('heading', { name: 'Finding 3' })
      expect(writeFindingStatus).toHaveBeenCalledWith(id(2), { status: 'confirmed' }, 1)
      expect(screen.getByTestId('triage-counts')).toHaveTextContent(
        '1 decided, 0 sent for approval, 1 skipped'
      )
    } finally {
      Object.defineProperty(window, 'innerWidth', { configurable: true, value: width })
    }
  })
})

describe('TriageMode layout and tally', () => {
  it('shows one finding with its decision under it; the queue is an overlay opened by Queue or q', async () => {
    seed(3)
    await ready()
    // No permanent queue column.
    expect(screen.queryByTestId('triage-queue')).toBeNull()
    const article = screen.getByRole('article')
    const region = screen.getByRole('region', { name: 'Decision' })
    expect(article.compareDocumentPosition(region) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    const queueButton = screen.getByRole('button', { name: /^Queue/ })
    expect(queueButton).toHaveAttribute('aria-expanded', 'false')
    press('q')
    const sheet = await screen.findByRole('dialog', { name: 'Queue' })
    const items = within(sheet).getAllByRole('button', { name: /Finding \d/ })
    expect(items).toHaveLength(3)
    fireEvent.click(items[2])
    await screen.findByRole('heading', { name: 'Finding 3' })
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Queue' })).toBeNull())
  })

  it('findings passed over because they are gone count as skipped, with one note instead of a stack', async () => {
    NotFound = await notFoundError()
    try {
      seed(3)
      // The window lists three findings that are no longer readable.
      fetchTriageWindow.mockResolvedValueOnce({
        items: [7, 8, 9].map((n) => ({
          id: id(n),
          title: `Gone ${n}`,
          status: 'new',
          rowVersion: 1,
        })),
        total: 3,
        lastPage: true,
      })
      render(<TriageMode />)
      const done = await screen.findByTestId('triage-done')
      expect(done).toHaveTextContent('0 decided, 0 sent for approval, 3 skipped.')
      expect(screen.getByTestId('triage-counts')).toHaveTextContent('3 skipped')
      const { toast } = await import('sonner')
      const notes = vi
        .mocked(toast.info)
        .mock.calls.filter(([text]) => /No longer available/.test(String(text)))
      expect(notes).toHaveLength(3)
      // Each replaces the last one: one id, so they never stack over the header.
      for (const [, opts] of notes) expect(opts).toEqual({ id: 'triage-passed-over' })
    } finally {
      NotFound = undefined
    }
  })
})
