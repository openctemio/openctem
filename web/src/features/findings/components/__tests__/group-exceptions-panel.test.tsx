/**
 * A group exception in the approvals inbox: the members, and the decision
 * with the same response handling as a single approval (more sign-offs
 * needed, applied with canceled members, refusal reasons, already decided),
 * a rejection that needs a reason, and cancel offered to the requester only.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { toast } from 'sonner'
import { ApiClientError } from '@/lib/api/error-handler'
import { batchSourceTitle, GroupExceptionSheet } from '../group-exceptions-panel'
import { translate } from '@/lib/i18n'
import type { ApprovalBatch } from '../../api/use-approval-batches'
import { notApprovedMemberCount, waitingMemberCount } from '../../lib/group-exception-count'

const api = vi.hoisted(() => ({
  approve: vi.fn(),
  reject: vi.fn(),
  cancel: vi.fn(),
  leaveOut: vi.fn(),
  selfApprove: vi.fn(),
}))
const state = vi.hoisted(() => ({ batch: null as Record<string, unknown> | null }))
const mockMutate = vi.fn()
vi.mock('../../api/use-approval-batches', () => ({
  approvalBatchApi: api,
  useApprovalBatch: () => ({
    data: state.batch,
    error: null,
    isLoading: false,
    mutate: mockMutate,
  }),
  useApprovalBatches: () => ({ data: null, isLoading: false, mutate: vi.fn() }),
}))

vi.mock('@/lib/permissions', () => ({
  Can: ({ children }: { children: React.ReactNode }) => children,
  Permission: { FindingsApprove: 'findings:approve', FindingsWrite: 'findings:write' },
  usePermissions: () => ({ can: () => true }),
}))

// The self-approval dialog asks for an authenticator code; here only that it opens.
vi.mock('../finding-self-approve-dialog', () => ({
  FindingSelfApproveDialog: ({ batch }: { batch: { id: string } }) => (
    <div role="dialog">self-approve group {batch.id}</div>
  ),
}))

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const pendingBatch = {
  id: 'b-1',
  source_type: 'task',
  source_id: 't-1',
  source_title: 'Patch OpenSSL on edge hosts',
  requested_status: 'accepted',
  closure_reason: 'risk_accepted',
  justification: 'No maintenance window until December',
  expires_at: '2026-12-01T00:00:00Z',
  requested_by: 'requester-1',
  tier: 'dual',
  risk_class: 'critical',
  approvals_required: 2,
  approvals_collected: 0,
  status: 'pending',
  decide_by: '2026-10-23T00:00:00Z',
  member_count: 2,
  created_at: '2026-10-16T00:00:00Z',
  members: [
    {
      approval_id: 'a-1',
      finding_id: 'f-1',
      title: 'OpenSSL CVE on edge-1',
      severity: 'critical',
      status: 'pending',
      expires_at: '2026-11-15T00:00:00Z',
    },
    {
      approval_id: 'a-2',
      finding_id: 'f-2',
      title: 'OpenSSL CVE on edge-2',
      severity: 'high',
      status: 'pending',
    },
  ],
}

function renderSheet(currentUserId = 'approver-1') {
  const onDecided = vi.fn()
  render(
    <GroupExceptionSheet
      id="b-1"
      onOpenChange={vi.fn()}
      currentUserId={currentUserId}
      onDecided={onDecided}
    />
  )
  return { onDecided }
}

describe('GroupExceptionSheet', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    state.batch = { ...pendingBatch }
  })

  it('lists the members and links the task', () => {
    renderSheet()
    expect(screen.getByRole('link', { name: 'Patch OpenSSL on edge hosts' })).toHaveAttribute(
      'href',
      '/remediation/tasks/t-1'
    )
    expect(screen.getByText('OpenSSL CVE on edge-1')).toBeInTheDocument()
    expect(screen.getByText('OpenSSL CVE on edge-2')).toBeInTheDocument()
    expect(screen.getByText('0 of 2 approvals')).toBeInTheDocument()
  })

  // UX-236: one figure for how many findings wait, in the heading under the
  // title, above the list and on the button, after one was left out.
  it('names a selection by the findings still waiting everywhere in the sheet', () => {
    state.batch = {
      ...pendingBatch,
      source_type: 'selection',
      source_id: 's-1',
      source_title: '2 findings',
      approvals_required: 1,
      pending_count: 1,
      members: [pendingBatch.members[0], { ...pendingBatch.members[1], status: 'rejected' }],
    }
    renderSheet()
    expect(screen.queryByText(/2 findings/)).not.toBeInTheDocument()
    expect(screen.getByText('1 selected finding')).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: /selected finding/ })).not.toBeInTheDocument()
    expect(screen.getByRole('heading', { name: '1 finding' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Approve 1 finding' })).toBeInTheDocument()
  })

  it('records a sign-off while more are needed', async () => {
    const user = userEvent.setup()
    api.approve.mockResolvedValue({ ...pendingBatch, approvals_collected: 1 })
    const { onDecided } = renderSheet()
    await user.click(screen.getByRole('button', { name: 'Add my approval' }))
    await user.click(
      within(await screen.findByRole('alertdialog')).getByRole('button', {
        name: 'Add my approval',
      })
    )
    await waitFor(() =>
      expect(toast.success).toHaveBeenCalledWith('Your approval is recorded', {
        description: '1 more approval needed before the findings change.',
      })
    )
    expect(onDecided).toHaveBeenCalled()
  })

  it('reports the applied members and the ones canceled because they moved', async () => {
    const user = userEvent.setup()
    state.batch = { ...pendingBatch, approvals_required: 1 }
    api.approve.mockResolvedValue({
      ...pendingBatch,
      status: 'approved',
      approvals_collected: 1,
      approvals_required: 1,
      applied: 1,
      canceled: ['f-2'],
    })
    renderSheet()
    await user.click(screen.getByRole('button', { name: 'Approve 2 findings' }))
    await user.click(
      within(await screen.findByRole('alertdialog')).getByRole('button', {
        name: 'Approve 2 findings',
      })
    )
    await waitFor(() =>
      expect(toast.success).toHaveBeenCalledWith('Group exception approved', {
        description: '1 finding moved to Accepted risk. 1 left out because they changed meanwhile.',
      })
    )
  })

  it('shows why an approver is refused', async () => {
    const user = userEvent.setup()
    api.approve.mockRejectedValue(
      new ApiClientError('refused', 'APPROVER_NOT_ELIGIBLE', 403, { reason: 'asset_owner' })
    )
    renderSheet()
    await user.click(screen.getByRole('button', { name: 'Add my approval' }))
    await user.click(
      within(await screen.findByRole('alertdialog')).getByRole('button', {
        name: 'Add my approval',
      })
    )
    await waitFor(() =>
      expect(toast.error).toHaveBeenCalledWith(
        "You own this finding's asset, so you cannot approve hiding its risk."
      )
    )
  })

  it('says when the group was already decided', async () => {
    const user = userEvent.setup()
    api.approve.mockRejectedValue(new ApiClientError('gone', 'BATCH_NOT_PENDING', 409))
    renderSheet()
    await user.click(screen.getByRole('button', { name: 'Add my approval' }))
    await user.click(
      within(await screen.findByRole('alertdialog')).getByRole('button', {
        name: 'Add my approval',
      })
    )
    await waitFor(() =>
      expect(toast.error).toHaveBeenCalledWith(
        'This group exception was already decided, canceled or expired.'
      )
    )
  })

  it('a cancelled identity confirmation ends with the step-up message', async () => {
    const user = userEvent.setup()
    api.approve.mockRejectedValue(new ApiClientError('step up', 'STEP_UP_REQUIRED', 403))
    renderSheet()
    await user.click(screen.getByRole('button', { name: 'Add my approval' }))
    await user.click(
      within(await screen.findByRole('alertdialog')).getByRole('button', {
        name: 'Add my approval',
      })
    )
    await waitFor(() =>
      expect(toast.error).toHaveBeenCalledWith('Confirm your identity to approve this request.')
    )
  })

  it('rejects only with a reason', async () => {
    const user = userEvent.setup()
    api.reject.mockResolvedValue({ ...pendingBatch, status: 'rejected' })
    renderSheet()
    await user.click(screen.getByRole('button', { name: 'Reject' }))
    const dialog = await screen.findByRole('dialog', { name: 'Reject group exception' })
    const confirm = Array.from(dialog.querySelectorAll('button')).find(
      (b) => b.textContent === 'Reject'
    )!
    expect(confirm).toBeDisabled()
    await user.type(screen.getByRole('textbox'), 'Compensating control is not in place')
    expect(confirm).toBeEnabled()
    await user.click(confirm)
    await waitFor(() =>
      expect(api.reject).toHaveBeenCalledWith('b-1', 'Compensating control is not in place')
    )
  })

  it('offers cancel to the requester only, and no decision on their own request', () => {
    renderSheet('requester-1')
    expect(screen.getByRole('button', { name: 'Withdraw request' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Add my approval' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Reject' })).not.toBeInTheDocument()
  })

  it('an approver gets no cancel', () => {
    renderSheet('approver-1')
    expect(screen.queryByRole('button', { name: 'Withdraw request' })).not.toBeInTheDocument()
  })

  it('a decided group offers no action', () => {
    state.batch = { ...pendingBatch, status: 'approved' }
    renderSheet()
    expect(screen.queryByRole('button', { name: 'Add my approval' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Reject' })).not.toBeInTheDocument()
  })

  describe('leave out one member', () => {
    it('rejects one member with a reason and keeps the rest waiting', async () => {
      const user = userEvent.setup()
      api.leaveOut.mockResolvedValue({ ...pendingBatch, status: 'pending' })
      const { onDecided } = renderSheet()
      await user.click(screen.getByRole('button', { name: 'Leave out OpenSSL CVE on edge-1' }))
      const dialog = await screen.findByRole('dialog', { name: 'Leave this finding out?' })
      const confirm = within(dialog).getByRole('button', { name: 'Leave out' })
      expect(confirm).toBeDisabled()
      await user.type(within(dialog).getByRole('textbox'), 'Fixed already')
      await user.click(confirm)
      await waitFor(() => expect(api.leaveOut).toHaveBeenCalledWith('b-1', 'f-1', 'Fixed already'))
      expect(toast.success).toHaveBeenCalledWith('Left out of the group', {
        description:
          'The requester sees your reason. The rest of the group still waits for a decision.',
      })
      await waitFor(() => expect(onDecided).toHaveBeenCalled())
    })

    it('says the group closed when the last member was left out', async () => {
      const user = userEvent.setup()
      api.leaveOut.mockResolvedValue({ ...pendingBatch, status: 'rejected' })
      renderSheet()
      await user.click(screen.getByRole('button', { name: 'Leave out OpenSSL CVE on edge-2' }))
      const dialog = await screen.findByRole('dialog', { name: 'Leave this finding out?' })
      await user.type(within(dialog).getByRole('textbox'), 'Not ours')
      await user.click(within(dialog).getByRole('button', { name: 'Leave out' }))
      await waitFor(() =>
        expect(toast.success).toHaveBeenCalledWith('Left out of the group', {
          description: 'No finding is left waiting, so the group is closed as rejected.',
        })
      )
    })

    it('is not offered to the group requester, nor on a member already left out', () => {
      renderSheet('requester-1')
      expect(screen.queryAllByTestId('batch-member-leave-out')).toHaveLength(0)
    })

    it('is offered only on members still waiting', () => {
      state.batch = {
        ...pendingBatch,
        members: [{ ...pendingBatch.members[0], status: 'rejected' }, pendingBatch.members[1]],
      }
      renderSheet()
      expect(screen.getAllByTestId('batch-member-leave-out')).toHaveLength(1)
    })

    // UX-236: after one member is left out, the decision names what it still
    // changes, not the number the group started with.
    it('counts only the members still waiting on the last approval', async () => {
      state.batch = {
        ...pendingBatch,
        approvals_required: 1,
        members: [{ ...pendingBatch.members[0], status: 'rejected' }, pendingBatch.members[1]],
      }
      renderSheet()
      const approve = screen.getByRole('button', { name: 'Approve 1 finding' })
      await userEvent.click(approve)
      expect(
        await screen.findByText(/the 1 finding still in the group changes to/)
      ).toBeInTheDocument()
    })

    it('the sheet heading counts the members still waiting, not the starting number', () => {
      state.batch = {
        ...pendingBatch,
        members: [{ ...pendingBatch.members[0], status: 'rejected' }, pendingBatch.members[1]],
      }
      renderSheet()
      expect(screen.getByRole('heading', { name: '1 finding' })).toBeInTheDocument()
      expect(screen.queryByRole('heading', { name: '2 findings' })).not.toBeInTheDocument()
    })
  })

  describe('Approve myself (sole member)', () => {
    it('is offered to the sole owner on their own group, beside Cancel', async () => {
      const user = userEvent.setup()
      state.batch = { ...pendingBatch, self_approval_available: true }
      renderSheet('requester-1')
      expect(screen.getByRole('button', { name: 'Withdraw request' })).toBeInTheDocument()
      await user.click(screen.getByRole('button', { name: 'Approve myself' }))
      expect(screen.getByText('self-approve group b-1')).toBeInTheDocument()
    })

    it('is not offered to a requester who is not the sole owner', () => {
      state.batch = { ...pendingBatch, self_approval_available: false }
      renderSheet('requester-1')
      expect(screen.queryByRole('button', { name: 'Approve myself' })).toBeNull()
    })
  })
})

describe('waitingMemberCount', () => {
  const listRow = { ...pendingBatch, members: undefined } as ApprovalBatch
  it('a pending list row counts the members still waiting (the server count)', () => {
    expect(waitingMemberCount({ ...listRow, pending_count: 1 })).toBe(1)
  })
  it('falls back to the member count when the server sends no waiting count', () => {
    expect(waitingMemberCount(listRow)).toBe(2)
  })
  it('a decided group keeps the number it was decided with', () => {
    expect(waitingMemberCount({ ...listRow, status: 'approved' as const, pending_count: 0 })).toBe(
      2
    )
  })
  // UX-399: 1 approved and 2 left out reads 1 (and "2 left out"), not 3.
  it('an approved group counts what it approved and how many were left out', () => {
    const decided = {
      ...listRow,
      status: 'approved' as const,
      member_count: 3,
      pending_count: 0,
      approved_count: 1,
      left_out_count: 2,
      skipped_count: 0,
    }
    expect(waitingMemberCount(decided)).toBe(1)
    expect(notApprovedMemberCount(decided)).toBe(2)
    expect(notApprovedMemberCount({ ...decided, left_out_count: 1, skipped_count: 1 })).toBe(2)
    expect(
      batchSourceTitle({ ...decided, source_type: 'selection', source_title: '3 findings' }, ((
        k: string,
        d?: string,
        v?: Record<string, string | number>
      ) => translate({ [k]: d ?? k }, k, undefined, v, 'en')) as Parameters<
        typeof batchSourceTitle
      >[1])
    ).toBe('1 selected finding')
  })
  it('a rejected group counts every member, none left out', () => {
    const rejected = { ...listRow, status: 'rejected' as const, member_count: 3, left_out_count: 3 }
    expect(waitingMemberCount(rejected)).toBe(3)
    expect(notApprovedMemberCount(rejected)).toBe(0)
  })
})
