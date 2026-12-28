import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor, within } from '@testing-library/react'
import { FindingApprovalBand } from '../finding-approval-band'

let approvals: unknown[] | undefined
let userId: string | undefined
let perms: string[] = []
let locale = 'en'
let admin = false
let policy: Record<string, unknown> | undefined
const cancel = vi.fn()
const mutate = vi.fn()
const lastKey = vi.fn()
const approve = vi.fn()
const reject = vi.fn()

vi.mock('@/context/i18n-provider', () => ({
  useTranslation: () => ({
    t: (_k: string, fallback?: string, vars?: Record<string, string>) =>
      (fallback ?? _k).replace(/\{(\w+)\}/g, (_m, v) => vars?.[v] ?? ''),
    locale,
  }),
}))
vi.mock('@/context/permission-provider', () => ({
  usePermissions: () => ({ hasPermission: (p: string) => perms.includes(p) }),
}))
vi.mock('@/lib/permissions', () => ({
  Permission: {
    FindingsApprove: 'findings:approve',
    FindingsWrite: 'findings:write',
    FindingsRequest: 'findings:request',
  },
  usePermissions: () => ({ isAdmin: () => admin }),
}))
// The self-approval dialog asks for an authenticator code; here only that it opens.
vi.mock('../../finding-self-approve-dialog', () => ({
  FindingSelfApproveDialog: ({ approval }: { approval: { id: string } }) => (
    <div role="dialog">self-approve {approval.id}</div>
  ),
}))
vi.mock('@/hooks/use-display-user', () => ({ useDisplayUser: () => ({ id: userId }) }))
vi.mock('@/components/link', () => ({
  default: ({ href, children, ...r }: { href: string; children: React.ReactNode }) => (
    <a href={href} {...r}>
      {children}
    </a>
  ),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('../../../api/use-findings-api', () => ({
  useFindingApprovals: (id: string | undefined) => {
    lastKey(id)
    return { data: approvals, mutate }
  },
  useCancelApproval: () => ({ trigger: cancel, isMutating: false }),
  useFindingApi: () => ({ data: undefined }),
  useApproveStatus: () => ({ trigger: approve, isMutating: false }),
  useRejectApproval: () => ({ trigger: reject, isMutating: false }),
  useFindingApprovalPolicy: (_id: string, _status: string, enabled: boolean) => ({
    data: enabled ? policy : undefined,
  }),
}))

const pending = {
  id: 'a1',
  tenant_id: 't',
  finding_id: 'f1',
  requested_status: 'false_positive',
  requested_by: 'req',
  requested_by_name: 'An Nguyen',
  justification: 'test-only route',
  status: 'pending',
  created_at: new Date().toISOString(),
}

beforeEach(() => {
  vi.clearAllMocks()
  approvals = [pending]
  perms = ['findings:write', 'findings:approve']
  locale = 'en'
  admin = false
  policy = undefined
})

describe('FindingApprovalBand', () => {
  it('says when the request was made in the console language', () => {
    approvals = [{ ...pending, created_at: new Date(Date.now() - 3 * 3600_000).toISOString() }]
    const { unmount } = render(<FindingApprovalBand findingId="f1" />)
    expect(screen.getByText(/Requested by An Nguyen .*3 hours ago/)).toBeInTheDocument()
    unmount()
    locale = 'vi'
    render(<FindingApprovalBand findingId="f1" />)
    expect(screen.getByText(/Requested by An Nguyen .*3 giờ trước/)).toBeInTheDocument()
  })

  it('shows nothing without a pending request', () => {
    approvals = [{ ...pending, status: 'approved' }]
    const { container } = render(<FindingApprovalBand findingId="f1" />)
    expect(container).toBeEmptyDOMElement()
  })

  it('shows the closure reason label as the reason and the justification as a note', () => {
    approvals = [{ ...pending, closure_reason: 'detection_error', justification: 'False' }]
    render(<FindingApprovalBand findingId="f1" />)
    expect(screen.getByText(/Reason:\s*Scanner was wrong/)).toBeInTheDocument()
    expect(screen.getByText('Note: False')).toBeInTheDocument()
    expect(screen.queryByText(/Reason:\s*False/)).toBeNull()
  })

  it('shows no note line when the requester wrote none', () => {
    approvals = [{ ...pending, closure_reason: 'detection_error', justification: '' }]
    render(<FindingApprovalBand findingId="f1" />)
    expect(screen.queryByText(/Note:/)).toBeNull()
  })

  it('requests approvals for the finding whatever its status', () => {
    render(<FindingApprovalBand findingId="f1" />)
    expect(lastKey).toHaveBeenCalledWith('f1')
  })

  it('lets the requester cancel, and no one is sent to the inbox for their own request', async () => {
    userId = 'req'
    cancel.mockResolvedValue({})
    render(<FindingApprovalBand findingId="f1" />)
    expect(screen.getByText(/Requested by You/)).toBeInTheDocument()
    // Never offered to decide their own request.
    expect(screen.queryByRole('button', { name: /Approve/ })).toBeNull()
    fireEvent.click(screen.getByTestId('finding-approval-cancel'))
    expect(cancel).not.toHaveBeenCalled()
    fireEvent.click(
      within(await screen.findByRole('alertdialog')).getByRole('button', {
        name: 'Withdraw request',
      })
    )
    await waitFor(() => expect(cancel).toHaveBeenCalledTimes(1))
    await waitFor(() => expect(mutate).toHaveBeenCalled())
  })

  it('lets an approver decide in place, with what changed since the request', async () => {
    userId = 'approver'
    approvals = [{ ...pending, changed_since_request: ['kev'] }]
    approve.mockResolvedValue({ status: 'approved' })
    const onDecided = vi.fn()
    render(<FindingApprovalBand findingId="f1" onDecided={onDecided} />)
    expect(screen.getByText(/Requested by An Nguyen/)).toBeInTheDocument()
    expect(screen.getByText('Changed since the request: now in CISA KEV')).toBeInTheDocument()
    expect(screen.queryByTestId('finding-approval-cancel')).toBeNull()
    // The shared queue decision: outline, named with the status asked for,
    // the sign-in step said on Approve.
    const approveButton = screen.getByRole('button', { name: /^Approve \S/ })
    expect(approveButton).toHaveAttribute('data-variant', 'outline')
    expect(approveButton).toHaveAccessibleDescription(
      'You confirm your sign-in before the approval is saved.'
    )
    fireEvent.click(approveButton)
    // A confirmation first (the API then asks for the sign-in again).
    expect(approve).not.toHaveBeenCalled()
    const dialog = await screen.findByRole('alertdialog')
    fireEvent.click(within(dialog).getByRole('button', { name: /Approve/ }))
    await waitFor(() => expect(approve).toHaveBeenCalledTimes(1))
    await waitFor(() => expect(onDecided).toHaveBeenCalled())
    expect(mutate).toHaveBeenCalled()
  })

  it('rejects only with a reason', async () => {
    userId = 'approver'
    reject.mockResolvedValue({})
    render(<FindingApprovalBand findingId="f1" />)
    fireEvent.click(screen.getByRole('button', { name: 'Reject False positive request' }))
    const dialog = await screen.findByRole('dialog')
    const submit = within(dialog).getByRole('button', { name: 'Reject' })
    expect(submit).toBeDisabled()
    fireEvent.change(within(dialog).getByRole('textbox'), {
      target: { value: 'WAF rule not deployed' },
    })
    fireEvent.click(submit)
    await waitFor(() => expect(reject).toHaveBeenCalledWith({ reason: 'WAF rule not deployed' }))
  })

  it('lets a requester who may only ask for decisions cancel their own request, no one else', () => {
    perms = ['findings:request']
    userId = 'req'
    const { unmount } = render(<FindingApprovalBand findingId="f1" />)
    expect(screen.getByTestId('finding-approval-cancel')).toBeInTheDocument()
    unmount()
    userId = 'other'
    const other = render(<FindingApprovalBand findingId="f1" />)
    expect(screen.queryByTestId('finding-approval-cancel')).toBeNull()
    other.unmount()
    perms = []
    userId = 'req'
    render(<FindingApprovalBand findingId="f1" />)
    expect(screen.queryByTestId('finding-approval-cancel')).toBeNull()
  })

  it('is read-only for another viewer: no cancel, no decision', () => {
    userId = 'other'
    perms = ['findings:write']
    render(<FindingApprovalBand findingId="f1" />)
    expect(screen.getByTestId('finding-approval-band')).toBeInTheDocument()
    expect(screen.queryByTestId('finding-approval-cancel')).toBeNull()
    expect(screen.queryByRole('button', { name: /Approve/ })).toBeNull()
  })

  it('names the requester: a current member, a former member, a platform actor', () => {
    userId = 'viewer'
    approvals = [
      { ...pending, id: 'm', requested_by: 'u-member', requested_by_name: 'An Nguyen' },
      { ...pending, id: 'f', requested_by: 'u-gone', requested_by_name: undefined },
      {
        ...pending,
        id: 'a',
        requested_by: '',
        requested_by_name: undefined,
        requested_by_actor: 'ai_triage',
      },
    ]
    render(<FindingApprovalBand findingId="f1" />)
    const lines = screen.getAllByText(/^Requested by /).map((e) => e.textContent ?? '')
    expect(lines).toHaveLength(3)
    expect(lines[0]).toMatch(/^Requested by An Nguyen /)
    expect(lines[1]).toMatch(/^Requested by Former member /)
    expect(lines[2]).toMatch(/^Requested by AI triage /)
  })

  it('says whose AI agent asked, and when nobody gave it the work', () => {
    userId = 'viewer'
    const byPentest = { ...pending, requested_by: 'u-pentest', requested_by_name: 'Pentest' }
    const via = { kind: 'ai_agent', name: 'Pentest', person: { id: 'u1', name: 'Le Ha' } }
    approvals = [
      { ...byPentest, id: 'given', via },
      { ...byPentest, id: 'own', via: { ...via, automatic: true } },
      { ...byPentest, id: 'gone', via: { ...via, person: undefined, former_member: true } },
    ]
    render(<FindingApprovalBand findingId="f1" />)
    const lines = screen
      .getAllByTestId('via-line')
      .map((line) => line.closest('p')?.textContent ?? '')
    expect(lines[0]).toMatch(/^Requested by Le Ha, via Pentest, AI agent .*ago$/)
    expect(lines[1]).toMatch(/^Requested by Pentest, ran by itself, AI agent .*ago$/)
    expect(lines[2]).toMatch(/^Requested by Former member, via Pentest, AI agent .*ago$/)
    fireEvent.click(screen.getByRole('button', { name: /ran by itself/ }))
    expect(screen.getAllByText('Le Ha is responsible for this AI agent.').length).toBeGreaterThan(0)
  })

  it('marks a request through an application once, with the person it was for', () => {
    approvals = [
      {
        ...pending,
        requested_via: 'Claude',
        via: { kind: 'connected', name: 'Claude', person: { id: 'req', name: 'An Nguyen' } },
      },
    ]
    render(<FindingApprovalBand findingId="f1" />)
    expect(screen.getByTestId('via-line')).toHaveTextContent('An Nguyen, via Claude')
    expect(screen.getAllByTestId('ai-badge')).toHaveLength(1)
  })

  it("decides with the queue's outline controls, named by the request", () => {
    userId = 'approver'
    render(<FindingApprovalBand findingId="f1" />)
    const approveBtn = screen.getByRole('button', { name: 'Approve False positive request' })
    const rejectBtn = screen.getByRole('button', { name: 'Reject False positive request' })
    expect(approveBtn).toHaveAttribute('data-slot', 'queue-approve')
    expect(rejectBtn).toHaveAttribute('data-slot', 'queue-reject')
    // Never a filled button: the page header holds the one main action.
    for (const b of [approveBtn, rejectBtn]) expect(b).toHaveAttribute('data-variant', 'outline')
  })

  describe('why it waits', () => {
    it('says the organization asks a second person, in the level in force', () => {
      userId = 'req'
      policy = { fp_approval: 'high_and_above' }
      approvals = [{ ...pending, policy_reasons: ['fp_level'], eligible_approver_count: 2 }]
      render(<FindingApprovalBand findingId="f1" />)
      expect(screen.getByTestId('awaiting-approval-why')).toHaveTextContent(
        'Your organization asks a second person to check every serious false positive.'
      )
    })

    it('links owners and administrators to the setting, and nobody else', () => {
      approvals = [{ ...pending, policy_reasons: ['fp_level'] }]
      admin = true
      const { unmount } = render(<FindingApprovalBand findingId="f1" />)
      expect(screen.getByRole('link', { name: 'Change who approves' })).toHaveAttribute(
        'href',
        '/settings/approvals#approval-levels'
      )
      unmount()
      admin = false
      render(<FindingApprovalBand findingId="f1" />)
      expect(screen.queryByRole('link', { name: 'Change who approves' })).toBeNull()
    })

    it('says nobody else can approve when nobody could', () => {
      approvals = [
        { ...pending, policy_reasons: ['no_eligible_approver'], eligible_approver_count: 0 },
      ]
      render(<FindingApprovalBand findingId="f1" />)
      expect(screen.getByTestId('awaiting-approval-why')).toHaveTextContent(
        'Nobody else can approve this. Ask an owner to give someone the approve permission.'
      )
    })

    it('shows no why line for a request without stored reasons', () => {
      render(<FindingApprovalBand findingId="f1" />)
      expect(screen.getByTestId('awaiting-approval-why')).toBeEmptyDOMElement()
    })
  })

  describe('Approve myself', () => {
    it('is offered to the sole owner on their own request, next to Cancel', () => {
      userId = 'req'
      approvals = [
        {
          ...pending,
          policy_reasons: ['no_eligible_approver'],
          eligible_approver_count: 0,
          self_approval_available: true,
        },
      ]
      render(<FindingApprovalBand findingId="f1" />)
      expect(screen.getByTestId('finding-approval-cancel')).toBeInTheDocument()
      // The sole owner gets the way out, not "ask an owner".
      expect(screen.getByTestId('awaiting-approval-why')).toBeEmptyDOMElement()
      fireEvent.click(screen.getByRole('button', { name: 'Approve myself' }))
      expect(screen.getByRole('dialog')).toHaveTextContent('self-approve a1')
    })

    it('is not offered to a member who is not the sole owner', () => {
      userId = 'req'
      approvals = [{ ...pending, self_approval_available: false }]
      render(<FindingApprovalBand findingId="f1" />)
      expect(screen.queryByRole('button', { name: 'Approve myself' })).toBeNull()
    })

    it('is not offered without the approve permission', () => {
      userId = 'req'
      perms = ['findings:write']
      approvals = [{ ...pending, self_approval_available: true }]
      render(<FindingApprovalBand findingId="f1" />)
      expect(screen.queryByRole('button', { name: 'Approve myself' })).toBeNull()
    })
  })
})
