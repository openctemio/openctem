import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { provisionAdministrator, requestAdminPromotion } from '../api/use-admin-users'
import { CreateAdminDialog } from '../components/create-admin-dialog'
import { AdminApiError } from '@console/lib/admin-api/client'

vi.mock('../api/use-admin-users', () => ({
  provisionAdministrator: vi.fn(),
  requestAdminPromotion: vi.fn(),
}))

vi.mock('../api/use-platform-roles', () => ({
  usePlatformRoles: () => ({
    data: {
      roles: [
        { key: 'platform_viewer', name: 'Read-only', description: '', base: true },
        { key: 'operator', name: 'Operator', description: 'Runs the fleet', base: false },
        { key: 'billing', name: 'Billing', description: 'Sets limits', base: false },
      ],
    },
  }),
}))

const mail = vi.hoisted(() => ({ data: undefined as { enabled: boolean } | undefined }))
vi.mock('../api/use-email-settings', () => ({
  useEmailSettings: () => ({ data: mail.data }),
}))

// Radix Select in jsdom.
Element.prototype.scrollIntoView = () => {}
Element.prototype.hasPointerCapture = () => false
Element.prototype.releasePointerCapture = () => {}
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const admin = { id: 'a1', email: 'bob@corp.example', name: 'Bob', role: 'readonly' }

async function submitInvitation() {
  const user = userEvent.setup()
  render(<CreateAdminDialog onCreated={vi.fn()} />)
  await user.click(screen.getByRole('button', { name: 'New administrator' }))
  await user.type(await screen.findByLabelText('Name'), 'Bob')
  await user.type(screen.getByLabelText('Email'), 'bob@corp.example')
  await user.click(screen.getByRole('button', { name: 'Send invitation' }))
}

describe('CreateAdminDialog', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    mail.data = undefined
  })

  describe('an additional role', () => {
    async function inviteOperator(reason?: string) {
      const user = userEvent.setup()
      render(<CreateAdminDialog onCreated={vi.fn()} />)
      await user.click(screen.getByRole('button', { name: 'New administrator' }))
      await user.type(await screen.findByLabelText('Name'), 'Bob')
      await user.type(screen.getByLabelText('Email'), 'bob@corp.example')
      await user.click(screen.getByRole('combobox', { name: 'Role' }))
      const options = await screen.findAllByRole('option')
      expect(options.map((o) => o.textContent)).toEqual([
        'Platform owner',
        'Platform admin',
        'Read-only',
        'Operator',
        'Billing',
      ])
      await user.click(screen.getByRole('option', { name: 'Operator' }))
      expect(screen.getByText(/Runs the shared sensor fleet/)).toBeInTheDocument()
      if (reason) await user.type(screen.getByLabelText('Reason'), reason)
      await user.click(screen.getByRole('button', { name: 'Send invitation' }))
    }
    const link = 'https://app.example.test/set-password#token=abc'
    // Braces on purpose: a function returned from a hook is run after the test.
    beforeEach(() => {
      vi.mocked(provisionAdministrator).mockResolvedValue({
        admin,
        invitation_emailed: false,
        invitation_url: link,
      } as never)
    })

    // One request: the person confirms once, and nobody is left half set up.
    it('sends the account and the role in one request', async () => {
      await inviteOperator('runs the fleet')
      expect(await screen.findByText('Operator was given.')).toBeInTheDocument()
      expect(screen.getByText(link)).toBeInTheDocument()
      expect(provisionAdministrator).toHaveBeenCalledTimes(1)
      expect(provisionAdministrator).toHaveBeenCalledWith({
        email: 'bob@corp.example',
        name: 'Bob',
        role: 'readonly',
        break_glass: false,
        platform_role: 'operator',
        reason: 'runs the fleet',
      })
    })

    it.each([undefined, 'too short'])(
      'asks for a reason of ten characters before anything is sent (%s)',
      async (reason) => {
        await inviteOperator(reason)
        expect(await screen.findByText(/At least 10 characters/)).toBeInTheDocument()
        expect(provisionAdministrator).not.toHaveBeenCalled()
      }
    )

    it('says that nobody was added when the role needs a second approval', async () => {
      vi.mocked(provisionAdministrator).mockRejectedValue(
        new AdminApiError('no', 409, 'ROLE_NEEDS_APPROVAL')
      )
      await inviteOperator('runs the fleet')
      expect(
        await screen.findByText(/Operator needs a second approval, so nobody was added/)
      ).toBeInTheDocument()
      // What was typed stays, to send without the role.
      expect(screen.getByLabelText('Email')).toHaveValue('bob@corp.example')
    })
  })

  it('keeps what was typed when the invitation itself needs a second approval', async () => {
    vi.mocked(provisionAdministrator).mockRejectedValue(
      new AdminApiError('ask', 428, 'SECOND_APPROVAL_REQUIRED')
    )
    await submitInvitation()
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'New administrator' }))
    expect(await screen.findByLabelText('Name')).toHaveValue('Bob')
    expect(screen.getByLabelText('Email')).toHaveValue('bob@corp.example')
    await user.click(screen.getByRole('button', { name: 'Cancel' }))
    await user.click(screen.getByRole('button', { name: 'New administrator' }))
    expect(await screen.findByLabelText('Name')).toHaveValue('')
  })

  it('tells the person to use an address with no account yet', async () => {
    const user = userEvent.setup()
    render(<CreateAdminDialog onCreated={vi.fn()} />)
    await user.click(screen.getByRole('button', { name: 'New administrator' }))
    expect(
      await screen.findByText('Use an address with no account yet, such as name+admin@company.com.')
    ).toBeInTheDocument()
  })

  it('says the invitation was e-mailed and shows no password or link', async () => {
    vi.mocked(provisionAdministrator).mockResolvedValue({
      admin,
      invitation_emailed: true,
    } as never)
    await submitInvitation()
    expect(await screen.findByText(/An invitation was sent to this address/)).toBeInTheDocument()
    expect(screen.queryByText(/Temporary password/i)).not.toBeInTheDocument()
    expect(screen.queryByText('Invitation link')).not.toBeInTheDocument()
  })

  it('shows the link once when the platform cannot send e-mail', async () => {
    vi.mocked(provisionAdministrator).mockResolvedValue({
      admin,
      invitation_emailed: false,
      invitation_url: 'https://app.example.test/set-password#token=abc',
    } as never)
    await submitInvitation()
    expect(await screen.findByText('Invitation link')).toBeInTheDocument()
    expect(screen.getByText('https://app.example.test/set-password#token=abc')).toBeInTheDocument()
    expect(screen.getByText(/shown once/)).toBeInTheDocument()
  })

  it('says so when the invitation e-mail failed, without any link', async () => {
    vi.mocked(provisionAdministrator).mockResolvedValue({
      admin,
      invitation_emailed: false,
      invitation_failed: true,
    } as never)
    await submitInvitation()
    expect(await screen.findByText(/invitation email could not be sent/)).toBeInTheDocument()
    expect(screen.queryByText('Invitation link')).not.toBeInTheDocument()
  })

  it('offers to promote an email that already has an account', async () => {
    vi.mocked(provisionAdministrator).mockRejectedValue(
      new AdminApiError('This email already has an account.', 409, 'EMAIL_HAS_ACCOUNT')
    )
    vi.mocked(requestAdminPromotion).mockResolvedValue({
      id: 'p1',
      email: 'bob@corp.example',
      role: 'readonly',
      reason: 'on-call',
      created_at: '',
      expires_at: '',
    })
    await submitInvitation()
    expect(
      await screen.findByText('This email already has an account. Promote it instead?')
    ).toBeInTheDocument()
    expect(screen.getByText(/need 2FA on and must confirm by signing in/)).toBeInTheDocument()
    const submit = screen.getByRole('button', { name: 'Promote existing account' })
    expect(submit).toBeEnabled()

    const user = userEvent.setup()
    // Pressing without a reason says what is missing and sends nothing.
    await user.click(submit)
    expect(await screen.findByText('Enter a reason.')).toBeInTheDocument()
    expect(requestAdminPromotion).not.toHaveBeenCalled()

    await user.type(screen.getByLabelText('Reason'), 'on-call')
    await user.click(submit)
    expect(requestAdminPromotion).toHaveBeenCalledWith({
      email: 'bob@corp.example',
      role: 'readonly',
      reason: 'on-call',
    })
    expect(await screen.findByText('Promotion sent')).toBeInTheDocument()
  })

  it('shows why an account cannot be promoted', async () => {
    vi.mocked(provisionAdministrator).mockRejectedValue(
      new AdminApiError('This email already has an account.', 409, 'EMAIL_HAS_ACCOUNT')
    )
    vi.mocked(requestAdminPromotion).mockRejectedValue(
      new AdminApiError(
        'This account has no two-step sign-in. Ask them to turn on 2FA in their account first.',
        422,
        'PROMOTION_NOT_ALLOWED'
      )
    )
    await submitInvitation()
    const user = userEvent.setup()
    await user.type(await screen.findByLabelText('Reason'), 'on-call')
    await user.click(screen.getByRole('button', { name: 'Promote existing account' }))
    expect(await screen.findByText(/turn on 2FA in their account first/)).toBeInTheDocument()
  })

  describe('promotion when the platform cannot send email', () => {
    const hasAccount = () =>
      vi
        .mocked(provisionAdministrator)
        .mockRejectedValue(
          new AdminApiError('This email already has an account.', 409, 'EMAIL_HAS_ACCOUNT')
        )

    it('says it first, turns the button off and offers the two ways out', async () => {
      mail.data = { enabled: false }
      hasAccount()
      await submitInvitation()
      expect(await screen.findByText(/cannot send email/)).toBeInTheDocument()
      expect(screen.getByText(/different address is needed/)).toBeInTheDocument()
      expect(screen.getByRole('button', { name: 'Promote existing account' })).toBeDisabled()
      expect(screen.getByRole('link', { name: 'Set up email' })).toHaveAttribute(
        'href',
        '/system/email'
      )
      const user = userEvent.setup()
      await user.click(screen.getByRole('button', { name: 'Use another address' }))
      expect(await screen.findByLabelText('Email')).toHaveFocus()
      expect(requestAdminPromotion).not.toHaveBeenCalled()
    })

    it('shows no warning and keeps the button on when email is set up', async () => {
      mail.data = { enabled: true }
      hasAccount()
      await submitInvitation()
      await screen.findByText('This email already has an account. Promote it instead?')
      expect(screen.queryByText(/cannot send email/)).not.toBeInTheDocument()
      expect(screen.getByRole('button', { name: 'Promote existing account' })).toBeEnabled()
    })

    it('keeps the button on once a reason is typed, and sends the promotion', async () => {
      mail.data = { enabled: true }
      hasAccount()
      vi.mocked(requestAdminPromotion).mockResolvedValue({
        id: 'p1',
        email: 'bob@corp.example',
        role: 'readonly',
        reason: 'on-call',
        created_at: '',
        expires_at: '',
      })
      await submitInvitation()
      await screen.findByText('This email already has an account. Promote it instead?')
      const user = userEvent.setup()
      await user.type(screen.getByLabelText('Reason'), 'on-call')
      const submit = screen.getByRole('button', { name: 'Promote existing account' })
      expect(submit).toBeEnabled()
      await user.click(submit)
      expect(requestAdminPromotion).toHaveBeenCalledWith({
        email: 'bob@corp.example',
        role: 'readonly',
        reason: 'on-call',
      })
    })

    it('shows what the chosen role can do, and that Read-only cannot configure SSO', async () => {
      mail.data = { enabled: true }
      hasAccount()
      await submitInvitation()
      expect(await screen.findByText(/View only/)).toBeInTheDocument()
      expect(screen.getByText(/Read-only cannot set up SSO/)).toBeInTheDocument()
    })
  })
})
