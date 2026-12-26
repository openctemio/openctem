import { describe, it, expect, vi, beforeEach } from 'vitest'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { saveSocialProvider, testSocialProvider } from '../api/use-platform-settings'
import { SocialLoginSettingsForm } from '../components/social-login-settings-form'
import type { SocialLoginSettings, SocialProvider } from '../types'

vi.mock('../api/use-platform-settings', async (orig) => ({
  ...(await orig<typeof import('../api/use-platform-settings')>()),
  saveSocialProvider: vi.fn(),
  testSocialProvider: vi.fn(),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn(), warning: vi.fn() } }))

const provider = (
  p: SocialProvider['provider'],
  over: Partial<SocialProvider> = {}
): SocialProvider => ({
  provider: p,
  enabled: false,
  client_id: '',
  secret_set: false,
  scopes: [],
  default_scopes: ['openid', 'email'],
  source: 'none',
  locked_by_environment: false,
  env_var: `OAUTH_${p.toUpperCase()}_CLIENT_SECRET`,
  active: false,
  undecryptable: false,
  redirect_uri: `https://ctem.example.com/auth/callback/${p}`,
  ...over,
})

const settings = (over: Partial<SocialLoginSettings> = {}): SocialLoginSettings => ({
  providers: [provider('google'), provider('github'), provider('microsoft')],
  master_enabled: true,
  javascript_origin: 'https://ctem.example.com',
  signup_accounts: 'closed',
  version: 3,
  ...over,
})

beforeEach(() => {
  vi.mocked(saveSocialProvider).mockReset().mockResolvedValue(settings())
  vi.mocked(testSocialProvider).mockReset().mockResolvedValue({ result: 'valid' })
})

describe('Social login settings', () => {
  it('shows the exact redirect URI of each provider and the JavaScript origin of Google', () => {
    render(<SocialLoginSettingsForm settings={settings()} canEdit onSaved={() => {}} />)
    const google = within(screen.getByTestId('social-google'))
    // Shown as text to copy, never as an input box that cuts them.
    expect(google.getByText('https://ctem.example.com/auth/callback/google')).toBeInTheDocument()
    expect(google.getByText('https://ctem.example.com')).toBeInTheDocument()
    expect(
      within(screen.getByTestId('social-microsoft')).getByText(
        'https://ctem.example.com/auth/callback/microsoft'
      )
    ).toBeInTheDocument()
    expect(
      within(screen.getByTestId('social-github')).queryByLabelText('Authorized JavaScript origin')
    ).toBeNull()
  })

  it('never shows the stored secret, keeps it when untouched and sends the reason', async () => {
    const s = settings({
      providers: [
        provider('google', {
          client_id: 'g-id.apps.example',
          secret_set: true,
          enabled: true,
          active: true,
        }),
        provider('github'),
        provider('microsoft'),
      ],
    })
    render(<SocialLoginSettingsForm settings={s} canEdit onSaved={() => {}} />)
    const card = within(screen.getByTestId('social-google'))
    expect(card.getByText('Stored, never shown')).toBeInTheDocument()
    await userEvent.click(card.getByLabelText('Offer on the sign-in page'))
    await userEvent.click(card.getByRole('button', { name: 'Save changes' }))
    const dialog = within(screen.getByRole('alertdialog'))
    await userEvent.type(dialog.getByLabelText('Reason'), 'pause for maintenance')
    const buttons = dialog.getAllByRole('button')
    await userEvent.click(buttons[buttons.length - 1])
    await waitFor(() => expect(saveSocialProvider).toHaveBeenCalled())
    const [name, body] = vi.mocked(saveSocialProvider).mock.calls[0]
    expect(name).toBe('google')
    expect(body.secret).toBeUndefined()
    expect(body).toMatchObject({
      enabled: false,
      client_id: 'g-id.apps.example',
      reason: 'pause for maintenance',
      version: 3,
    })
  })

  it('states who can sign in when a provider is turned on while sign-up is closed', async () => {
    render(<SocialLoginSettingsForm settings={settings()} canEdit onSaved={() => {}} />)
    const card = within(screen.getByTestId('social-github'))
    await userEvent.click(card.getByLabelText('Offer on the sign-in page'))
    expect(card.getByText(/Public sign-up is closed/)).toBeInTheDocument()
  })

  it('tests the configuration without showing the secret', async () => {
    render(<SocialLoginSettingsForm settings={settings()} canEdit onSaved={() => {}} />)
    const card = within(screen.getByTestId('social-github'))
    // Nothing to test yet: no idle, disabled button.
    expect(card.queryByRole('button', { name: 'Test configuration' })).toBeNull()
    await userEvent.type(card.getByLabelText('Client ID'), 'Iv1.abcdef123456')
    await userEvent.type(card.getByLabelText('Client secret'), 'candidate-secret-123')
    await userEvent.click(card.getByRole('button', { name: 'Test configuration' }))
    await waitFor(() =>
      expect(testSocialProvider).toHaveBeenCalledWith('github', {
        client_id: 'Iv1.abcdef123456',
        secret: 'candidate-secret-123',
      })
    )
  })

  it('is read-only and says why when the server environment sets the provider', () => {
    const s = settings({
      providers: [
        provider('google'),
        provider('github', {
          locked_by_environment: true,
          source: 'environment',
          secret_set: true,
          active: true,
          enabled: true,
        }),
        provider('microsoft'),
      ],
    })
    render(<SocialLoginSettingsForm settings={s} canEdit onSaved={() => {}} />)
    const card = within(screen.getByTestId('social-github'))
    expect(card.getByText('Set by the server environment')).toBeInTheDocument()
    const code = Array.from(screen.getByTestId('social-github').querySelectorAll('code')).find(
      (c) => c.textContent === 'OAUTH_GITHUB_CLIENT_SECRET'
    )
    expect(code?.closest('[role="status"]')).toHaveTextContent(
      /Locked by the server configuration \(OAUTH_GITHUB_CLIENT_SECRET\)/
    )
    expect(card.getByLabelText('Client ID')).toBeDisabled()
    expect(card.queryByRole('button', { name: 'Save changes' })).toBeNull()
    // An editable provider shows its save bar once something changed.
    const google = within(screen.getByTestId('social-google'))
    expect(google.queryByRole('button', { name: 'Save changes' })).toBeNull()
    fireEvent.change(google.getByLabelText('Client ID'), { target: { value: 'new-client' } })
    expect(google.getByRole('button', { name: 'Save changes' })).toBeInTheDocument()
  })

  it('is read-only for an administrator who is not a super admin', () => {
    render(<SocialLoginSettingsForm settings={settings()} canEdit={false} onSaved={() => {}} />)
    // The page says why once (SettingsPage readOnly); each provider's fields are locked.
    for (const field of screen.getAllByLabelText('Client ID')) expect(field).toBeDisabled()
    expect(screen.queryByRole('button', { name: 'Test configuration' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Save changes' })).toBeNull()
  })

  it('says what is missing at the field and keeps Save off, before the reason is asked', async () => {
    render(<SocialLoginSettingsForm settings={settings()} canEdit onSaved={() => {}} />)
    const card = within(screen.getByTestId('social-github'))
    await userEvent.click(card.getByLabelText('Offer on the sign-in page'))
    expect(card.getByText('Enter the client ID.')).toBeInTheDocument()
    expect(card.getByText('Enter the client secret.')).toBeInTheDocument()
    expect(card.getByRole('button', { name: /Save changes/ })).toBeDisabled()
    await userEvent.type(card.getByLabelText('Client ID'), 'Iv1.abc')
    expect(card.getByRole('button', { name: /Save changes/ })).toBeDisabled()
    await userEvent.type(card.getByLabelText('Client secret'), 'candidate')
    expect(card.queryByText('Enter the client secret.')).toBeNull()
    expect(card.getByRole('button', { name: /Save changes/ })).toBeEnabled()
  })

  it('asks for the secret of a new client ID instead of sending the stored one', () => {
    const s = settings({
      providers: [provider('google', { client_id: 'old', secret_set: true, enabled: true })],
    })
    render(<SocialLoginSettingsForm settings={s} canEdit onSaved={() => {}} />)
    const card = within(screen.getByTestId('social-google'))
    fireEvent.change(card.getByLabelText('Client ID'), { target: { value: 'new' } })
    expect(
      card.getByText('Enter the client secret that goes with the new client ID.')
    ).toBeInTheDocument()
    expect(card.getByRole('button', { name: /Save changes/ })).toBeDisabled()
  })

  it('advises the test before an untested client is offered, not after the test', async () => {
    render(<SocialLoginSettingsForm settings={settings()} canEdit onSaved={() => {}} />)
    const card = within(screen.getByTestId('social-github'))
    await userEvent.click(card.getByLabelText('Offer on the sign-in page'))
    await userEvent.type(card.getByLabelText('Client ID'), 'Iv1.abc')
    await userEvent.type(card.getByLabelText('Client secret'), 'candidate')
    await userEvent.click(card.getByRole('button', { name: /Save changes/ }))
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent(/have not been tested/)
    await userEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }))
    await userEvent.click(card.getByRole('button', { name: 'Test configuration' }))
    await userEvent.click(card.getByRole('button', { name: /Save changes/ }))
    expect(await screen.findByRole('alertdialog')).not.toHaveTextContent(/have not been tested/)
  })
})
