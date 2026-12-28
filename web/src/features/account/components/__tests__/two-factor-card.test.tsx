import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { TwoFactorCard } from '../two-factor-card'
import type { TwoFactorStatus } from '../../types/account.types'

const status = vi.fn<() => { status?: TwoFactorStatus; isLoading: boolean; mutate: () => void }>()
const setupTwoFactor = vi.fn()
const enableTwoFactor = vi.fn()
const disableTwoFactor = vi.fn()
const regenerateRecoveryCodes = vi.fn()
const startReplace = vi.fn()
const confirmReplace = vi.fn()

vi.mock('../../api/use-security', () => ({
  useTwoFactorStatus: () => status(),
  useSetupTwoFactor: () => ({ setupTwoFactor, isSettingUp: false }),
  useEnableTwoFactor: () => ({ enableTwoFactor, isEnabling: false }),
  useDisableTwoFactor: () => ({ disableTwoFactor, isDisabling: false }),
  useRegenerateRecoveryCodes: () => ({ regenerateRecoveryCodes, isRegenerating: false }),
  useReplaceTwoFactor: () => ({
    startReplace,
    confirmReplace,
    isStarting: false,
    isConfirming: false,
  }),
}))

const base: TwoFactorStatus = {
  supported: true,
  enabled: false,
  recovery_codes_remaining: 0,
  required_by_organization: false,
}
const mutate = vi.fn()

describe('TwoFactorCard', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('explains that the identity provider owns 2FA for federated accounts', () => {
    status.mockReturnValue({ status: { ...base, supported: false }, isLoading: false, mutate })
    render(<TwoFactorCard />)
    expect(screen.getByText(/identity provider/i)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /set up/i })).not.toBeInTheDocument()
  })

  it('shows the organization requirement while off', () => {
    status.mockReturnValue({
      status: { ...base, required_by_organization: true },
      isLoading: false,
      mutate,
    })
    render(<TwoFactorCard />)
    expect(screen.getByText('Required by your organization')).toBeInTheDocument()
  })

  it('shows the date a platform requirement starts while the user is still in grace', () => {
    status.mockReturnValue({
      status: { ...base, grace_due_at: '2026-11-09T00:00:00Z' },
      isLoading: false,
      mutate,
    })
    render(<TwoFactorCard />)
    expect(screen.getByText(/Required from/)).toBeInTheDocument()
    expect(screen.queryByText('Required by your organization')).not.toBeInTheDocument()
  })

  it('enrolls: QR + code, then shows backup codes once and signs other sessions out', async () => {
    status.mockReturnValue({ status: base, isLoading: false, mutate })
    setupTwoFactor.mockResolvedValue({
      secret: 'JBSWY3DPEHPK3PXP',
      otpauth_uri: 'otpauth://totp/OpenCTEM:a?secret=JBSWY3DPEHPK3PXP&issuer=OpenCTEM',
    })
    enableTwoFactor.mockResolvedValue(['aaaaa-bbbbb', 'ccccc-ddddd'])
    const signedOut = vi.fn()
    const user = userEvent.setup()
    render(<TwoFactorCard email="a@acme.io" onOtherSessionsSignedOut={signedOut} />)

    await user.click(screen.getByRole('button', { name: 'Turn on two-factor authentication' }))
    expect(await screen.findByRole('img', { name: /qr code/i })).toBeInTheDocument()
    await user.type(screen.getByLabelText('Authentication code'), '123456')
    expect(screen.getByRole('button', { name: 'Turn on' })).toBeDisabled()
    await user.type(screen.getByLabelText('Current password'), 'my-password')
    await user.click(screen.getByRole('button', { name: 'Turn on' }))

    expect(enableTwoFactor).toHaveBeenCalledWith({ password: 'my-password', code: '123456' })
    expect(await screen.findByText('aaaaa-bbbbb')).toBeInTheDocument()
    expect(signedOut).toHaveBeenCalled()
    const done = screen.getByRole('button', { name: 'Done' })
    expect(done).toBeDisabled()
    await user.click(screen.getByLabelText('I have saved my backup codes'))
    expect(done).toBeEnabled()
  })

  it('keeps the dialog open with an inline error on a wrong code', async () => {
    status.mockReturnValue({ status: base, isLoading: false, mutate })
    setupTwoFactor.mockResolvedValue({
      secret: 'JBSWY3DPEHPK3PXP',
      otpauth_uri: 'otpauth://totp/x?secret=JBSWY3DPEHPK3PXP',
    })
    enableTwoFactor.mockRejectedValue(new Error('Invalid verification code'))
    const user = userEvent.setup()
    render(<TwoFactorCard />)
    await user.click(screen.getByRole('button', { name: 'Turn on two-factor authentication' }))
    await screen.findByRole('img', { name: /qr code/i })
    await user.type(screen.getByLabelText('Current password'), 'my-password')
    // With the password given, the sixth digit submits on its own.
    await user.type(screen.getByLabelText('Authentication code'), '000000')
    expect(await screen.findByRole('alert')).toHaveTextContent('Invalid verification code')
    expect(enableTwoFactor).toHaveBeenCalledTimes(1)
    expect(screen.getByLabelText('Authentication code')).toHaveValue('')
  })

  it('after a wrong code, says which entry of the app to use', async () => {
    const entry = 'otpauth://totp/OpenCTEM:ana@example.com?secret=JBSWY3DPEHPK3PXP'
    const wrong = Object.assign(new Error('m'), { code: 'MFA_CODE_INVALID' })
    status.mockReturnValue({ status: base, isLoading: false, mutate })
    setupTwoFactor.mockResolvedValue({ secret: 'JBSWY3DPEHPK3PXP', otpauth_uri: entry })
    enableTwoFactor.mockRejectedValue(wrong)
    const user = userEvent.setup()
    const { unmount } = render(<TwoFactorCard />)
    await user.click(screen.getByRole('button', { name: 'Turn on two-factor authentication' }))
    await screen.findByRole('img', { name: /qr code/i })
    await user.type(screen.getByLabelText('Current password'), 'my-password')
    await user.type(screen.getByLabelText('Authentication code'), '000000')
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'use the newest one and delete the older one'
    )
    unmount()

    // While replacing, the older entry still signs the person in: keep it.
    status.mockReturnValue({
      status: { ...base, enabled: true, recovery_codes_remaining: 5 },
      isLoading: false,
      mutate,
    })
    startReplace.mockResolvedValue({ secret: 'JBSWY3DPEHPK3PXP', otpauth_uri: entry })
    confirmReplace.mockRejectedValue(wrong)
    render(<TwoFactorCard />)
    await user.click(screen.getByRole('button', { name: 'Manage' }))
    await user.click(screen.getByRole('button', { name: 'Replace authenticator' }))
    await user.type(screen.getByLabelText('Current password'), 'my-password')
    const dialog = await screen.findByRole('dialog')
    await user.type(within(dialog).getAllByRole('textbox')[0], '111111')
    await user.type(await screen.findByLabelText('Code from the new app'), '000000')
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('use the newest one')
    expect(alert).not.toHaveTextContent('delete')
  })

  it('turning off needs the password and a code', async () => {
    status.mockReturnValue({
      status: {
        ...base,
        enabled: true,
        enabled_at: '2026-09-01T00:00:00Z',
        recovery_codes_remaining: 2,
      },
      isLoading: false,
      mutate,
    })
    disableTwoFactor.mockResolvedValue({ message: 'ok' })
    const user = userEvent.setup()
    render(<TwoFactorCard />)
    expect(screen.getByText(/2 backup codes left/)).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Manage' }))
    await user.click(screen.getByRole('button', { name: 'Turn off' }))
    const submit = screen.getAllByRole('button', { name: 'Turn off' }).at(-1)!
    expect(submit).toBeDisabled()
    await user.type(screen.getByLabelText('Current password'), 'Secret-123')
    await user.type(screen.getByLabelText('Code from your authenticator app'), '123456')
    await waitFor(() =>
      expect(disableTwoFactor).toHaveBeenCalledWith({ password: 'Secret-123', code: '123456' })
    )
  })

  it('turning off says other sessions end and refreshes the session list', async () => {
    status.mockReturnValue({
      status: { ...base, enabled: true, recovery_codes_remaining: 5, can_turn_off: true },
      isLoading: false,
      mutate,
    })
    disableTwoFactor.mockResolvedValue({ message: 'ok', other_sessions_ended: true })
    const signedOut = vi.fn()
    const user = userEvent.setup()
    render(<TwoFactorCard onOtherSessionsSignedOut={signedOut} />)
    await user.click(screen.getByRole('button', { name: 'Manage' }))
    await user.click(screen.getByRole('button', { name: 'Turn off' }))
    expect(screen.getByText(/other sessions are signed out/i)).toBeInTheDocument()
    await user.type(screen.getByLabelText('Current password'), 'Secret-123')
    await user.type(screen.getByLabelText('Code from your authenticator app'), '123456')
    await waitFor(() => expect(signedOut).toHaveBeenCalled())
  })

  it('while required: no Turn off, names who requires it, offers Replace', async () => {
    status.mockReturnValue({
      status: {
        ...base,
        enabled: true,
        recovery_codes_remaining: 5,
        required_by_organization: true,
        required_by: { organizations: ['Acme', 'Beta'], platform: true },
        can_turn_off: false,
      },
      isLoading: false,
      mutate,
    })
    render(<TwoFactorCard />)
    expect(screen.queryByRole('button', { name: 'Turn off' })).not.toBeInTheDocument()
    expect(screen.getByText('Required by Acme, Beta and the platform')).toBeInTheDocument()
    expect(screen.getByText(/stays on while required/i)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Manage' }))
    expect(screen.getByRole('button', { name: 'Replace authenticator' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Turn off' })).not.toBeInTheDocument()
  })

  it('names the platform alone when only the floor requires it', () => {
    status.mockReturnValue({
      status: {
        ...base,
        enabled: true,
        recovery_codes_remaining: 5,
        required_by: { organizations: [], platform: true },
        can_turn_off: false,
      },
      isLoading: false,
      mutate,
    })
    render(<TwoFactorCard />)
    expect(screen.getByText('Required by the platform')).toBeInTheDocument()
  })

  it('replaces the authenticator: backup code, then the new app, then new codes', async () => {
    status.mockReturnValue({
      status: {
        ...base,
        enabled: true,
        recovery_codes_remaining: 5,
        required_by: { organizations: ['Acme'], platform: false },
        can_turn_off: false,
      },
      isLoading: false,
      mutate,
    })
    startReplace.mockResolvedValue({
      secret: 'JBSWY3DPEHPK3PXP',
      otpauth_uri: 'otpauth://totp/x?secret=JBSWY3DPEHPK3PXP',
    })
    confirmReplace.mockResolvedValue(['nnnnn-mmmmm'])
    const signedOut = vi.fn()
    const user = userEvent.setup()
    render(<TwoFactorCard email="a@acme.io" onOtherSessionsSignedOut={signedOut} />)

    await user.click(screen.getByRole('button', { name: 'Manage' }))
    await user.click(screen.getByRole('button', { name: 'Replace authenticator' }))
    await user.type(screen.getByLabelText('Current password'), 'Secret-123')
    await user.click(screen.getByRole('button', { name: 'Use a backup code instead' }))
    await user.type(screen.getByLabelText('Backup code'), 'abcde-fghjk')
    await waitFor(() =>
      expect(startReplace).toHaveBeenCalledWith({ password: 'Secret-123', code: 'abcdefghjk' })
    )
    expect(await screen.findByRole('img', { name: /qr code/i })).toBeInTheDocument()
    await user.type(screen.getByLabelText('Code from the new app'), '654321')
    await waitFor(() => expect(confirmReplace).toHaveBeenCalledWith('654321'))
    expect(await screen.findByText('nnnnn-mmmmm')).toBeInTheDocument()
    expect(signedOut).toHaveBeenCalled()
    expect(screen.getByRole('button', { name: 'Done' })).toBeDisabled()
  })

  it('turning off accepts a backup code instead', async () => {
    status.mockReturnValue({
      status: { ...base, enabled: true, recovery_codes_remaining: 2 },
      isLoading: false,
      mutate,
    })
    disableTwoFactor.mockResolvedValue({ message: 'ok' })
    const user = userEvent.setup()
    render(<TwoFactorCard />)
    await user.click(screen.getByRole('button', { name: 'Manage' }))
    await user.click(screen.getByRole('button', { name: 'Turn off' }))
    await user.type(screen.getByLabelText('Current password'), 'Secret-123')
    await user.click(screen.getByRole('button', { name: 'Use a backup code instead' }))
    await user.type(screen.getByLabelText('Backup code'), 'abcde-fghjk')
    await waitFor(() =>
      expect(disableTwoFactor).toHaveBeenCalledWith({ password: 'Secret-123', code: 'abcdefghjk' })
    )
  })

  it('regenerates backup codes with a TOTP code', async () => {
    status.mockReturnValue({
      status: { ...base, enabled: true, recovery_codes_remaining: 10 },
      isLoading: false,
      mutate,
    })
    regenerateRecoveryCodes.mockResolvedValue(['zzzzz-yyyyy'])
    const user = userEvent.setup()
    render(<TwoFactorCard />)
    await user.click(screen.getByRole('button', { name: 'Manage' }))
    await user.click(screen.getByRole('button', { name: /new backup codes/i }))
    await user.type(screen.getByLabelText('Code from your authenticator app'), '123456')
    await waitFor(() => expect(regenerateRecoveryCodes).toHaveBeenCalledTimes(1))
    expect(regenerateRecoveryCodes).toHaveBeenCalledWith('123456')
    expect(await screen.findByText('zzzzz-yyyyy')).toBeInTheDocument()
  })
})

describe('TwoFactorCard redesign (R4)', () => {
  beforeEach(() => vi.clearAllMocks())

  it('off: the first block calls to turn it on, with the only filled button', () => {
    status.mockReturnValue({ status: base, isLoading: false, mutate })
    render(<TwoFactorCard />)
    const call = screen.getByTestId('two-factor-call')
    expect(call).toHaveTextContent('Only a password protects this account')
    const turnOn = within(call).getByRole('button', { name: 'Turn on two-factor authentication' })
    expect(turnOn).toHaveAttribute('data-variant', 'default')
    expect(
      screen.getAllByRole('button').filter((b) => b.getAttribute('data-variant') === 'default')
    ).toHaveLength(1)
  })

  it('off and required by an organization with a deadline: says who and until when', () => {
    status.mockReturnValue({
      status: {
        ...base,
        required_by_organization: true,
        required_by: { organizations: ['Acme'], platform: false },
        grace_due_at: '2026-12-31T00:00:00Z',
      },
      isLoading: false,
      mutate,
    })
    render(<TwoFactorCard />)
    const call = screen.getByTestId('two-factor-call')
    expect(call).toHaveTextContent('Required by Acme')
    expect(call).toHaveTextContent(/Dec 31, 2026/)
  })

  it('on: a plain row with the number of backup codes and no call block', () => {
    status.mockReturnValue({
      status: {
        ...base,
        enabled: true,
        enabled_at: '2026-12-01T00:00:00Z',
        recovery_codes_remaining: 8,
      },
      isLoading: false,
      mutate,
    })
    render(<TwoFactorCard />)
    expect(screen.queryByTestId('two-factor-call')).toBeNull()
    expect(screen.getByText('Two-factor authentication is on')).toBeInTheDocument()
    expect(screen.getByText('8 backup codes left')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Manage' })).toBeInTheDocument()
  })

  it('on with three codes or fewer: keeps the low-codes warning', () => {
    status.mockReturnValue({
      status: { ...base, enabled: true, recovery_codes_remaining: 2 },
      isLoading: false,
      mutate,
    })
    render(<TwoFactorCard />)
    expect(screen.getByText('2 backup codes left')).toHaveAttribute('data-low', 'true')
  })

  it('keeps its name for screen readers: a region named two-factor authentication', () => {
    status.mockReturnValue({ status: base, isLoading: false, mutate })
    render(<TwoFactorCard />)
    expect(screen.getByRole('region', { name: 'Two-factor authentication' })).toBeInTheDocument()
  })
})
