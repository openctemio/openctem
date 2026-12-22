/**
 * UX-117: Approve from the row menu passes the same answer as the detail
 * sheet. A person the policy refuses (here: the owner of the matched asset)
 * is told why and has no Approve to press, so the call that would answer 403
 * is never made.
 * UX-372: approve and reject call the thing an exception, and Reject says
 * that it waits for a reason.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { toast } from 'sonner'

const triggerApprove = vi.hoisted(() => vi.fn())
const triggerReject = vi.hoisted(() => vi.fn())
const detail = vi.hoisted(() => ({
  current: undefined as Record<string, unknown> | undefined,
  error: undefined as Error | undefined,
}))
const me = vi.hoisted(() => ({ id: undefined as string | undefined }))

const rule = {
  id: 'r-1',
  name: 'Ignore staging scanner noise',
  status: 'pending',
  requested_by: 'user-asker',
  suppression_type: 'false_positive',
  created_at: '2026-10-01T00:00:00Z',
  updated_at: '2026-10-01T00:00:00Z',
}

vi.mock('@/features/remediation-hub/api/use-owner-names', () => ({
  useOwnerNames: () => ({ user: () => undefined }),
}))
vi.mock('@/features/exceptions', async (orig) => {
  const real = await orig<typeof import('@/features/exceptions')>()
  return {
    ...real,
    useSuppression: (id: string | undefined) => ({
      data: id ? detail.current : undefined,
      error: id ? detail.error : undefined,
    }),
    useSuppressions: () => ({
      data: { data: [rule] },
      isLoading: false,
      error: undefined,
      mutate: vi.fn(),
    }),
    useApproveSuppression: () => ({ trigger: triggerApprove, isMutating: false }),
    useMarkSuppressionReviewed: () => ({ trigger: vi.fn() }),
    useRejectSuppression: () => ({ trigger: triggerReject, isMutating: false }),
    useDeleteSuppression: () => ({ trigger: vi.fn(), isMutating: false }),
    SuppressionFormDialog: () => null,
    SuppressionDetailSheet: () => null,
    SuppressionApprovePreview: () => <p>preview</p>,
  }
})
vi.mock('@/features/shared/components/self-approve-dialog', () => ({
  SelfApproveDialog: ({ open }: { open: boolean }) =>
    open ? <div role="dialog">approve your own</div> : null,
}))
vi.mock('@/components/layout', () => ({
  Main: ({ children }: { children: React.ReactNode }) => <main>{children}</main>,
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  Can: ({ children }: { children: React.ReactNode }) => <>{children}</>,
  usePermissions: () => ({ can: () => true }),
}))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => '/exceptions',
  useSearchParams: () => new URLSearchParams(),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('@/hooks/use-my-user-id', () => ({ useMyUserId: () => me.id }))

import ExceptionsPage from '../page'

// No pause between user actions (the default waits a timer tick after each
// one) and the reason is pasted, not typed key by key: the page is heavy, and a
// loaded CI worker spent the whole 5 s on the pauses.
const user = userEvent.setup({ delay: null })

async function openFromMenu(item: 'Approve' | 'Reject') {
  render(<ExceptionsPage />)
  const menus = await screen.findAllByRole('button', { name: /^Actions for / })
  await user.click(menus[0])
  await user.click(await screen.findByRole('menuitem', { name: item }))
}

describe('Exceptions page approve', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    detail.current = { ...rule }
    detail.error = undefined
    me.id = undefined
  })

  it('tells the owner of the matched asset why, with no Approve to press', async () => {
    detail.current = {
      ...rule,
      viewer_approval_refusal: { code: 'APPROVER_NOT_ELIGIBLE', reason: 'asset_owner' },
    }
    await openFromMenu('Approve')
    const dialog = await screen.findByRole('alertdialog', {
      name: 'You cannot approve this exception',
    })
    expect(within(dialog).getByRole('alert')).toHaveTextContent(
      'You own the asset this request is about, so another person must approve it.'
    )
    expect(within(dialog).queryByText('preview')).not.toBeInTheDocument()
    const approve = within(dialog).getByRole('button', { name: 'Approve' })
    expect(approve).toBeDisabled()
    await user.click(approve)
    expect(triggerApprove).not.toHaveBeenCalled()
    expect(within(dialog).getByRole('button', { name: 'Close' })).toBeEnabled()
  })

  it('does not hand a refused requester the reason-and-code dialog', async () => {
    me.id = 'user-asker'
    detail.current = {
      ...rule,
      viewer_approval_refusal: { code: 'APPROVER_NOT_ELIGIBLE', reason: 'requester' },
    }
    await openFromMenu('Approve')
    expect(
      await screen.findByRole('alertdialog', { name: 'You cannot approve this exception' })
    ).toHaveTextContent('You asked for this, so another person must approve it.')
    expect(screen.queryByText('approve your own')).not.toBeInTheDocument()
  })

  it('keeps Approve off until the answer is known', async () => {
    detail.current = undefined
    await openFromMenu('Approve')
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent('Checking whether you can approve this exception…')
    expect(within(dialog).getByRole('button', { name: 'Approve' })).toBeDisabled()
  })

  it('approves an exception by one name when nothing refuses', async () => {
    triggerApprove.mockResolvedValue({ applied_findings: 1 })
    await openFromMenu('Approve')
    const dialog = await screen.findByRole('alertdialog', {
      name: 'Approve the exception "Ignore staging scanner noise"?',
    })
    await user.click(within(dialog).getByRole('button', { name: 'Approve' }))
    await waitFor(() =>
      expect(toast.success).toHaveBeenCalledWith('Exception approved; 1 open finding closed.')
    )
  })

  it('lets the sole owner approve their own exception with a reason and a code', async () => {
    me.id = 'user-asker'
    await openFromMenu('Approve')
    expect(await screen.findByText('approve your own')).toBeInTheDocument()
  })

  it('does not block when the answer cannot be read: the approve call decides', async () => {
    detail.current = undefined
    detail.error = new Error('offline')
    await openFromMenu('Approve')
    const dialog = await screen.findByRole('alertdialog')
    expect(within(dialog).getByRole('button', { name: 'Approve' })).toBeEnabled()
  })
})

describe('Exceptions page reject', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    detail.current = { ...rule }
  })

  it('says a reason is needed while Reject is off', async () => {
    triggerReject.mockResolvedValue(undefined)
    await openFromMenu('Reject')
    const dialog = await screen.findByRole('dialog', { name: 'Reject exception' })
    const reject = within(dialog).getByRole('button', { name: 'Reject' })
    expect(reject).toBeDisabled()
    expect(reject).toHaveAccessibleDescription('Type a reason to continue.')
    expect(within(dialog).getByTestId('reason-needed')).toBeVisible()
    await user.click(within(dialog).getByRole('textbox', { name: 'Reason for rejection' }))
    await user.paste('Not a false positive')
    expect(within(dialog).queryByTestId('reason-needed')).not.toBeInTheDocument()
    await user.click(reject)
    await waitFor(() =>
      expect(triggerReject).toHaveBeenCalledWith({ reason: 'Not a false positive' })
    )
    expect(toast.success).toHaveBeenCalledWith('Exception rejected')
  })
})
