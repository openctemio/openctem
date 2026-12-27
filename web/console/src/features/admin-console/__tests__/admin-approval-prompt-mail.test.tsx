/** What the approval dialog says after asking: sent, to whom, and by which way. */
import { act, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { AdminApprovalPrompt } from '../components/admin-approval-prompt'
import { AdminConfirmDialog } from '../components/admin-confirm-dialog'
import { ReasonConfirmDialog } from '../components/console-setting-parts'
import { requestAdminApproval } from '../api/use-admin-approvals'
import { useAdminUsers } from '../api/use-admin-users'
import { useEmailSettings } from '../api/use-email-settings'
import { AdminApiError } from '@console/lib/admin-api/client'

let ask: (n: unknown) => void = () => undefined
vi.mock('@console/lib/admin-api/client', async (original) => ({
  ...(await original<typeof import('@console/lib/admin-api/client')>()),
  setAdminApprovalPrompt: (fn: ((n: unknown) => void) | null) => {
    if (fn) ask = fn
  },
}))
vi.mock('../components/admin-console-shell', () => ({
  useAdmin: () => ({ id: 'me' }),
  useAdminOrNull: () => ({ id: 'me' }),
}))
vi.mock('../api/use-admin-approvals', () => ({ requestAdminApproval: vi.fn() }))
vi.mock('../api/use-email-settings', () => ({ useEmailSettings: vi.fn() }))
vi.mock('../api/use-admin-users', () => ({ useAdminUsers: vi.fn() }))
vi.mock('../api/use-console-factors', () => ({ useConsoleFactors: () => ({ data: undefined }) }))

const mail = (data: unknown) =>
  vi.mocked(useEmailSettings).mockReturnValue({ data } as ReturnType<typeof useEmailSettings>)
const owner = (id: string, patch: object = {}) => ({
  id,
  email: `${id}@op.test`,
  role: 'super_admin',
  is_active: true,
  is_break_glass: false,
  last_used_at: '2026-12-20T08:00:00Z',
  password_change_required: false,
  ...patch,
})
const roster = (rows: unknown[] | undefined, pages = 1) =>
  vi.mocked(useAdminUsers).mockReturnValue({
    data: rows && { data: rows, total_pages: pages },
  } as unknown as ReturnType<typeof useAdminUsers>)
const needed = { action: 'second_approval.off', target: 'off' }

async function askForIt(): Promise<HTMLElement> {
  render(<AdminApprovalPrompt />)
  act(() => ask(needed))
  await userEvent.type(screen.getByLabelText(/reason/i), 'planned maintenance')
  await userEvent.click(screen.getByRole('button', { name: 'Ask for approval' }))
  await screen.findByText('Request sent')
  return screen.getByRole('dialog')
}

describe('AdminApprovalPrompt', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    mail({ enabled: false })
    roster([owner('me'), owner('second')])
  })

  it('stays open after asking and says the request was sent and to whom', async () => {
    roster([
      owner('me'),
      owner('second'),
      owner('third'),
      owner('gone', { is_active: false }),
      owner('emergency', { is_break_glass: true }),
      owner('helper', { role: 'ops_admin' }),
      owner('invited', { last_used_at: undefined }),
      owner('temporary', { password_change_required: true }),
    ])
    const dialog = await askForIt()
    expect(dialog).toHaveTextContent('Your request went to second@op.test, third@op.test.')
    expect(dialog).toHaveTextContent(/repeat the action within 24 hours/i)
    for (const no of ['me@', 'gone@', 'emergency@', 'helper@', 'invited@', 'temporary@'])
      expect(dialog).not.toHaveTextContent(no)
    expect(within(dialog).queryByRole('alert')).toBeNull()
    expect(within(dialog).queryByRole('button', { name: 'Ask for approval' })).toBeNull()
    expect(within(dialog).getByRole('link', { name: 'Open approvals' })).toBeInTheDocument()
    await userEvent.click(within(dialog).getAllByRole('button', { name: 'Close' })[0])
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it.each([
    ['cannot be read', undefined, 1],
    ['has more than one page', [owner('me'), owner('second')], 2],
  ])('names nobody when the list of administrators %s', async (_name, rows, pages) => {
    roster(rows, pages)
    const dialog = await askForIt()
    expect(dialog).toHaveTextContent('Your request went to the other platform owners.')
    expect(dialog).not.toHaveTextContent('second@')
  })

  it('offers no way off a page that must stay, and tells the page that it was sent', async () => {
    const onSent = vi.fn()
    render(<AdminApprovalPrompt />)
    act(() => ask({ ...needed, keepPage: true, onSent }))
    await userEvent.type(screen.getByLabelText(/reason/i), 'planned maintenance')
    expect(onSent).not.toHaveBeenCalled()
    await userEvent.click(screen.getByRole('button', { name: 'Ask for approval' }))
    await screen.findByText('Request sent')
    expect(onSent).toHaveBeenCalledTimes(1)
    expect(screen.queryByRole('link', { name: 'Open approvals' })).toBeNull()
  })

  it('starts anew for another action', async () => {
    await askForIt()
    act(() => ask({ action: 'signup.open', target: 'open', reason: 'spring event' }))
    expect(screen.queryByText('Request sent')).toBeNull()
    expect(screen.getByLabelText(/reason/i)).toHaveValue('spring event')
  })

  it('stays on the ask form with the reason when the request itself fails', async () => {
    vi.mocked(requestAdminApproval).mockRejectedValueOnce(new Error('offline'))
    render(<AdminApprovalPrompt />)
    act(() => ask(needed))
    await userEvent.type(screen.getByLabelText(/reason/i), 'planned maintenance')
    await userEvent.click(screen.getByRole('button', { name: 'Ask for approval' }))
    expect(await screen.findByRole('alert')).toBeInTheDocument()
    expect(screen.queryByText('Request sent')).toBeNull()
  })

  it('starts with the reason that was typed for the action', () => {
    render(<AdminApprovalPrompt />)
    act(() => ask({ ...needed, reason: 'moving to one owner' }))
    expect(screen.getByLabelText(/reason/i)).toHaveValue('moving to one owner')
  })

  it.each([
    ['no mail server', { enabled: false }],
    ['a mail server that is not known (yet)', undefined],
  ])('says nothing about e-mail with %s', async (_name, settings) => {
    mail(settings)
    const dialog = await askForIt()
    expect(dialog).toHaveTextContent('They see it under Security > Approvals.')
    expect(dialog).not.toHaveTextContent(/e-?mail/i)
  })

  it('mentions e-mail when a mail server is set up', async () => {
    mail({ enabled: true, host: 'mail.example.com' })
    expect(await askForIt()).toHaveTextContent(/were told by email/i)
  })

  it('says the same on a request that already waits', () => {
    render(<AdminApprovalPrompt />)
    act(() => ask({ ...needed, pending_approval_id: 'a1' }))
    const dialog = screen.getByRole('dialog')
    expect(dialog).toHaveTextContent('Waiting for another platform owner')
    expect(dialog).toHaveTextContent('Your request went to second@op.test.')
    expect(dialog).not.toHaveTextContent(/e-?mail/i)
  })
})

describe('the confirmation an approval takes over', () => {
  const refused = () =>
    Promise.reject(
      new AdminApiError('server words', 428, 'SECOND_APPROVAL_REQUIRED', { ...needed })
    )

  it('closes without a red line (reason and code)', async () => {
    const onOpenChange = vi.fn()
    render(
      <AdminConfirmDialog
        open
        onOpenChange={onOpenChange}
        title="Reset"
        description="Resets it"
        confirmLabel="Reset it"
        reasonPlaceholder="Why"
        onConfirm={refused}
      />
    )
    await userEvent.type(screen.getByLabelText(/reason/i), 'lost the phone')
    await userEvent.click(screen.getByRole('button', { name: 'Reset it' }))
    await waitFor(() => expect(onOpenChange).toHaveBeenCalledWith(false))
    expect(screen.queryByText('server words')).toBeNull()
  })

  it('closes without a red line (settings)', async () => {
    const onOpenChange = vi.fn()
    render(
      <ReasonConfirmDialog
        open
        onOpenChange={onOpenChange}
        title="Turn off"
        desc="Turns it off"
        confirmText="Turn it off"
        onConfirm={refused}
      />
    )
    await userEvent.type(screen.getByLabelText(/reason/i), 'one owner left')
    await userEvent.click(screen.getByRole('button', { name: 'Turn it off' }))
    await waitFor(() => expect(onOpenChange).toHaveBeenCalledWith(false))
    expect(screen.queryByText('server words')).toBeNull()
  })
})
