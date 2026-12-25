import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { AdminApiError } from '@console/lib/admin-api/client'
import { saveEmailSettings, sendTestEmail } from '../api/use-email-settings'
import { EmailSettingsForm } from '../components/email-settings-form'

vi.mock('../api/use-email-settings', async (orig) => ({
  ...(await orig<typeof import('../api/use-email-settings')>()),
  saveEmailSettings: vi.fn(),
  sendTestEmail: vi.fn(),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const stored = {
  enabled: true,
  host: 'smtp.example.com',
  port: 587,
  username: 'mailer',
  password_set: true,
  from: 'noreply@example.com',
  from_name: 'OpenCTEM',
  starttls: true,
  version: 3,
}

beforeEach(() => {
  vi.mocked(saveEmailSettings).mockReset().mockResolvedValue(stored)
  vi.mocked(sendTestEmail).mockReset().mockResolvedValue(undefined)
})

async function saveWithCode() {
  await userEvent.click(screen.getByRole('button', { name: 'Save changes' }))
  await userEvent.type(screen.getByLabelText('Code from your authenticator app'), '123456')
  await userEvent.click(screen.getByRole('button', { name: 'Confirm' }))
}

describe('EmailSettingsForm', () => {
  it('never shows the stored password and keeps it when untouched', async () => {
    render(<EmailSettingsForm settings={stored} canEdit onSaved={() => {}} />)
    // A stored password is a status with Replace, never an input holding it.
    expect(screen.getByText('Stored, never shown')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Replace Password' }))
    const pw = screen.getByLabelText('Password') as HTMLInputElement
    expect(pw.value).toBe('')
    expect(pw.type).toBe('password')
    await userEvent.click(screen.getByRole('button', { name: 'Keep the stored one' }))

    await userEvent.clear(screen.getByLabelText('SMTP server'))
    await userEvent.type(screen.getByLabelText('SMTP server'), 'smtp2.example.com')
    await saveWithCode()
    await waitFor(() => expect(saveEmailSettings).toHaveBeenCalled())
    const body = vi.mocked(saveEmailSettings).mock.calls[0][0]
    expect(body).not.toHaveProperty('password')
    expect(body).toMatchObject({ host: 'smtp2.example.com', version: 3, totp_code: '123456' })
  })

  it('sends a new password, or an empty one to remove it', async () => {
    const { unmount } = render(<EmailSettingsForm settings={stored} canEdit onSaved={() => {}} />)
    await userEvent.click(screen.getByRole('button', { name: 'Replace Password' }))
    await userEvent.type(screen.getByLabelText('Password'), 'n3w-pass')
    await saveWithCode()
    await waitFor(() => expect(saveEmailSettings).toHaveBeenCalled())
    expect(vi.mocked(saveEmailSettings).mock.calls[0][0]).toMatchObject({ password: 'n3w-pass' })
    unmount()

    vi.mocked(saveEmailSettings).mockClear()
    render(<EmailSettingsForm settings={stored} canEdit onSaved={() => {}} />)
    await userEvent.click(screen.getByRole('button', { name: 'Remove Password' }))
    expect(screen.getByText('Removed when you save')).toBeInTheDocument()
    await saveWithCode()
    await waitFor(() => expect(saveEmailSettings).toHaveBeenCalled())
    expect(vi.mocked(saveEmailSettings).mock.calls[0][0]).toMatchObject({ password: '' })
  })

  it('describes the state the Send email switch is in', async () => {
    render(<EmailSettingsForm settings={stored} canEdit onSaved={() => {}} />)
    expect(screen.getByText(/^On: sign-up, invitation, verification and password/)).toBeVisible()
    expect(screen.queryByText(/^Off: no/)).toBeNull()
    await userEvent.click(screen.getByRole('switch', { name: /Send e-?mail/ }))
    expect(screen.getByText(/^Off: no/)).toBeVisible()
    expect(screen.queryByText(/^On: sign-up/)).toBeNull()
  })

  it('is read-only for an administrator who is not a super admin', () => {
    render(<EmailSettingsForm settings={stored} canEdit={false} onSaved={() => {}} />)
    expect(screen.queryByRole('button', { name: 'Save changes' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Send test' })).toBeNull()
    expect(screen.getByLabelText('SMTP server')).toBeDisabled()
  })

  it('sends the test e-mail', async () => {
    render(<EmailSettingsForm settings={stored} canEdit onSaved={() => {}} />)
    await userEvent.click(screen.getByRole('button', { name: 'Send test' }))
    await waitFor(() => expect(sendTestEmail).toHaveBeenCalledTimes(1))
    // The result stays on the page.
    expect(await screen.findByRole('status')).toHaveTextContent('Test email sent to your address')
  })

  it('sends a pasted CA certificate, never shows the stored one and can remove it', async () => {
    const { unmount } = render(
      <EmailSettingsForm
        settings={{ ...stored, ca_set: true, ca_fingerprint: 'ab12' }}
        canEdit
        onSaved={() => {}}
      />
    )
    const ca = screen.getByLabelText('Internal CA certificate') as HTMLTextAreaElement
    expect(ca.value).toBe('')
    expect(screen.getByText(/ab12/)).toBeTruthy()
    await userEvent.click(screen.getByLabelText('Remove the stored CA certificate'))
    await saveWithCode()
    await waitFor(() => expect(saveEmailSettings).toHaveBeenCalled())
    expect(vi.mocked(saveEmailSettings).mock.calls[0][0]).toMatchObject({ ca_pem: '' })
    unmount()

    vi.mocked(saveEmailSettings).mockClear()
    render(<EmailSettingsForm settings={stored} canEdit onSaved={() => {}} />)
    await userEvent.click(screen.getByLabelText('Internal CA certificate'))
    await userEvent.paste('-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----')
    await saveWithCode()
    await waitFor(() => expect(saveEmailSettings).toHaveBeenCalled())
    expect(vi.mocked(saveEmailSettings).mock.calls[0][0]).toMatchObject({
      ca_pem: expect.stringContaining('BEGIN CERTIFICATE'),
    })
  })

  it('says what to fix when the test e-mail fails', async () => {
    vi.mocked(sendTestEmail).mockRejectedValue(
      new AdminApiError('x', 502, 'EMAIL_TEST_FAILED', { reason: 'unknown_authority' })
    )
    render(<EmailSettingsForm settings={stored} canEdit onSaved={() => {}} />)
    await userEvent.click(screen.getByRole('button', { name: 'Send test' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(/certificate is not trusted/)
  })

  it.each([
    [{ reason: 'auth_method_unsupported', methods: 'NTLM, XOAUTH2' }, /offers only NTLM, XOAUTH2/],
    [{ reason: 'host_not_found' }, /No mail server was found under this name/],
    [{ reason: 'host_rejected' }, /private address.*Settings > Private networks/],
    [{ reason: 'auth_not_offered' }, /does not offer sign-in/],
    [{ reason: 'auth_needs_tls' }, /were not sent, because the connection is not encrypted/],
  ])('says why the test failed: %o', async (details, text) => {
    vi.mocked(sendTestEmail).mockRejectedValue(
      new AdminApiError('x', 502, 'EMAIL_TEST_FAILED', details)
    )
    render(<EmailSettingsForm settings={stored} canEdit onSaved={() => {}} />)
    await userEvent.click(screen.getByRole('button', { name: 'Send test' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(text)
  })
})
