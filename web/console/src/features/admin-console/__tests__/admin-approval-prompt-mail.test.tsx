/** What the approval dialog says about e-mail is true for this installation. */
import { act, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { toast } from 'sonner'

import { AdminApprovalPrompt } from '../components/admin-approval-prompt'
import { useEmailSettings } from '../api/use-email-settings'

let ask: (n: unknown) => void = () => undefined
vi.mock('@console/lib/admin-api/client', async (original) => ({
  ...(await original<typeof import('@console/lib/admin-api/client')>()),
  setAdminApprovalPrompt: (fn: ((n: unknown) => void) | null) => {
    if (fn) ask = fn
  },
}))
vi.mock('../api/use-admin-approvals', () => ({ requestAdminApproval: vi.fn() }))
vi.mock('../api/use-email-settings', () => ({ useEmailSettings: vi.fn() }))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const mail = (data: unknown) =>
  vi.mocked(useEmailSettings).mockReturnValue({ data } as ReturnType<typeof useEmailSettings>)
const needed = { action: 'second_approval.off', target: 'off' }

async function askForIt(): Promise<string> {
  render(<AdminApprovalPrompt />)
  act(() => ask(needed))
  await userEvent.type(screen.getByLabelText(/reason/i), 'planned maintenance')
  await userEvent.click(screen.getByRole('button', { name: 'Ask for approval' }))
  await waitFor(() => expect(toast.success).toHaveBeenCalled())
  return String(vi.mocked(toast.success).mock.calls[0][0])
}

describe('AdminApprovalPrompt', () => {
  beforeEach(() => vi.clearAllMocks())

  it.each([
    ['no mail server', { enabled: false }],
    ['a mail server that is not known (yet)', undefined],
  ])('says who can approve and nothing about e-mail with %s', async (_name, settings) => {
    mail(settings)
    const text = await askForIt()
    expect(text).toMatch(/another platform owner/i)
    expect(text).not.toMatch(/mail/i)
  })

  it('mentions e-mail when a mail server is set up', async () => {
    mail({ enabled: true, host: 'mail.example.com' })
    expect(await askForIt()).toMatch(/another platform owner.*email/i)
  })

  it('says the same on a request that already waits', () => {
    mail({ enabled: false })
    render(<AdminApprovalPrompt />)
    act(() => ask({ ...needed, pending_approval_id: 'a1' }))
    const dialog = screen.getByRole('dialog')
    expect(dialog).toHaveTextContent(/another platform owner can approve it/i)
    expect(dialog).not.toHaveTextContent(/e-?mail/i)
  })
})
