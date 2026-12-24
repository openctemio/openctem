import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import {
  saveAlertWebhook,
  saveCaptcha,
  saveOrgAIPolicy,
  savePlatformAI,
  setRegion,
  useRegionSettings,
  verifyCaptchaSecret,
} from '../api/use-platform-settings'
import { AdminApiError } from '@console/lib/admin-api/client'
import { CaptchaSettingsForm } from '../components/captcha-settings-form'
import { AlertWebhookForm } from '../components/alert-webhook-form'
import { PlatformAIForm } from '../components/platform-ai-form'
import { DeploymentRegionCard } from '../components/deployment-region-card'
import type { CaptchaSettings, PlatformAISettings, RegionSettings } from '../types'

vi.mock('../api/use-platform-settings', async (orig) => ({
  ...(await orig<typeof import('../api/use-platform-settings')>()),
  saveCaptcha: vi.fn(),
  verifyCaptchaSecret: vi.fn(),
  saveAlertWebhook: vi.fn(),
  sendTestAlert: vi.fn(),
  savePlatformAI: vi.fn(),
  saveOrgAIPolicy: vi.fn(),
  testPlatformAI: vi.fn(),
  setRegion: vi.fn(),
  useRegionSettings: vi.fn(),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn(), warning: vi.fn() } }))

const captcha: CaptchaSettings = {
  site_key: '0x4AAAAAAAsite',
  secret_set: true,
  source: 'console',
  locked_by_environment: false,
  env_var: 'CAPTCHA_TURNSTILE_SECRET',
  version: 2,
  changed_at: '2026-10-18T09:00:00Z',
  changed_by: 'root@example.test',
}

beforeEach(() => {
  vi.mocked(saveCaptcha).mockReset().mockResolvedValue(captcha)
  vi.mocked(verifyCaptchaSecret).mockReset().mockResolvedValue({ result: 'valid' })
  vi.mocked(saveAlertWebhook).mockReset()
  vi.mocked(savePlatformAI).mockReset()
  vi.mocked(setRegion).mockReset()
})

async function confirmWithReason(reason = 'rotate the key') {
  await userEvent.click(screen.getByRole('button', { name: 'Save changes' }))
  const confirmButton = () => {
    const buttons = within(screen.getByRole('alertdialog')).getAllByRole('button')
    return buttons[buttons.length - 1]
  }
  expect(confirmButton()).toBeDisabled()
  await userEvent.type(screen.getByLabelText('Reason'), reason)
  await userEvent.click(confirmButton())
}

describe('CAPTCHA settings', () => {
  it('never shows the stored secret, keeps it when untouched and sends the reason', async () => {
    render(<CaptchaSettingsForm settings={captcha} canEdit onSaved={() => {}} />)
    // A stored secret is a status with Replace and Remove, never an input.
    expect(screen.getByText('Stored, never shown')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Replace Secret key' })).toBeInTheDocument()
    expect(screen.getByText(/Changed by root@example.test/)).toBeInTheDocument()
    await userEvent.clear(screen.getByLabelText('Site key (public)'))
    await userEvent.type(screen.getByLabelText('Site key (public)'), '0x4AAAAAAAnew')
    await confirmWithReason()
    await waitFor(() => expect(saveCaptcha).toHaveBeenCalled())
    const body = vi.mocked(saveCaptcha).mock.calls[0][0]
    expect(body.secret).toBeUndefined()
    expect(body).toMatchObject({ site_key: '0x4AAAAAAAnew', reason: 'rotate the key', version: 2 })
  })

  const typeKeys = async () => {
    render(
      <CaptchaSettingsForm
        settings={{ ...captcha, site_key: '', secret_set: false }}
        canEdit
        onSaved={() => {}}
      />
    )
    await userEvent.type(screen.getByLabelText('Site key (public)'), '0x4AAAAAAAnew')
    await userEvent.type(screen.getByLabelText('Secret key'), '0x4AAAAAAAsecret')
  }

  it('checks a new secret before it asks for the reason and keeps a wrong one at its field', async () => {
    vi.mocked(verifyCaptchaSecret).mockResolvedValue({ result: 'invalid' })
    await typeKeys()
    await userEvent.click(screen.getByRole('button', { name: 'Save changes' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'The CAPTCHA service does not know this secret key'
    )
    expect(verifyCaptchaSecret).toHaveBeenCalledWith('0x4AAAAAAAsecret')
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument()
    // Typing again takes the message away.
    await userEvent.type(screen.getByLabelText('Secret key'), 'x')
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
  })

  it('saves an unchecked secret only on purpose', async () => {
    vi.mocked(verifyCaptchaSecret).mockResolvedValue({ result: 'unreachable' })
    await typeKeys()
    await userEvent.click(screen.getByRole('button', { name: 'Save changes' }))
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent('The secret key could not be checked')
    await userEvent.type(screen.getByLabelText('Reason'), 'no way out yet')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save without the check' }))
    await waitFor(() => expect(saveCaptcha).toHaveBeenCalled())
    expect(vi.mocked(saveCaptcha).mock.calls[0][0]).toMatchObject({ save_unchecked: true })
  })

  it('a checked secret is saved without the flag; a later refusal turns into the deliberate save', async () => {
    vi.mocked(saveCaptcha)
      .mockRejectedValueOnce(new AdminApiError('not checked', 409, 'CAPTCHA_SECRET_UNCHECKED'))
      .mockResolvedValueOnce(captcha)
    await typeKeys()
    await userEvent.click(screen.getByRole('button', { name: 'Save changes' }))
    const dialog = await screen.findByRole('alertdialog')
    await userEvent.type(screen.getByLabelText('Reason'), 'protect sign-in')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Change CAPTCHA keys' }))
    await userEvent.click(await screen.findByRole('button', { name: 'Save without the check' }))
    await waitFor(() => expect(saveCaptcha).toHaveBeenCalledTimes(2))
    const [first, second] = vi.mocked(saveCaptcha).mock.calls.map((c) => c[0])
    expect(first.save_unchecked).toBeUndefined()
    expect(second.save_unchecked).toBe(true)
  })

  it('is read-only and says why when the server configuration locks it', () => {
    render(
      <CaptchaSettingsForm
        settings={{ ...captcha, locked_by_environment: true }}
        canEdit
        onSaved={() => {}}
      />
    )
    // The variable is typed on the server: it reads as code in the sentence.
    const code = Array.from(document.querySelectorAll('code')).find(
      (c) => c.textContent === 'CAPTCHA_TURNSTILE_SECRET'
    )
    expect(code?.closest('[role="status"]')).toHaveTextContent(
      /Locked by the server configuration \(CAPTCHA_TURNSTILE_SECRET\)\. Change it on the server/
    )
    expect(screen.getByLabelText('Site key (public)')).toBeDisabled()
    expect(screen.queryByRole('button', { name: 'Save changes' })).not.toBeInTheDocument()
  })

  it('offers no change to a non-super admin', () => {
    render(<CaptchaSettingsForm settings={captcha} canEdit={false} onSaved={() => {}} />)
    // The page shows the view-only notice (SettingsPage readOnly); the form disables itself.
    expect(screen.queryByRole('button', { name: 'Save changes' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Check' })).not.toBeInTheDocument()
    expect(screen.getByLabelText('Site key (public)')).toBeDisabled()
  })
})

describe('Alert webhook', () => {
  it('shows only the host and sends a new address write-only', async () => {
    vi.mocked(saveAlertWebhook).mockResolvedValue({
      enabled: true,
      url_set: true,
      url_host: 'hooks.example.com',
      secret_set: false,
      version: 1,
    })
    render(
      <AlertWebhookForm
        settings={{
          enabled: false,
          url_set: true,
          url_host: 'hooks.example.com',
          secret_set: false,
          version: 1,
        }}
        canEdit
        onSaved={() => {}}
      />
    )
    expect(screen.getByText('Receiver: hooks.example.com')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Replace Webhook address' }))
    expect((screen.getByLabelText('Webhook address') as HTMLInputElement).value).toBe('')
    await userEvent.type(
      screen.getByLabelText('Webhook address'),
      'https://hooks.example.com/T0KEN'
    )
    await userEvent.click(screen.getByRole('switch', { name: /Send alerts to the webhook/ }))
    await confirmWithReason('page the on-call')
    await waitFor(() => expect(saveAlertWebhook).toHaveBeenCalled())
    expect(vi.mocked(saveAlertWebhook).mock.calls[0][0]).toMatchObject({
      enabled: true,
      url: 'https://hooks.example.com/T0KEN',
      reason: 'page the on-call',
    })
    expect(vi.mocked(saveAlertWebhook).mock.calls[0][0].secret).toBeUndefined()
  })

  it.each([
    ['ALERT_HOST_NOT_FOUND', /server name was not found/],
    ['ALERT_HOST_BLOCKED', /private address that is not open yet.*Private networks/],
  ])('says in plain words why an address was refused: %s', async (code, text) => {
    vi.mocked(saveAlertWebhook).mockRejectedValue(new AdminApiError('server words', 400, code))
    render(
      <AlertWebhookForm
        settings={{ enabled: false, url_set: false, url_host: '', secret_set: false, version: 0 }}
        canEdit
        onSaved={() => {}}
      />
    )
    await userEvent.type(screen.getByLabelText('Webhook address'), 'https://hoks.example.com/x')
    await confirmWithReason('page the on-call')
    expect(await screen.findByText(text)).toBeInTheDocument()
    expect(screen.queryByText('server words')).toBeNull()
  })
})

describe('Platform AI provider', () => {
  const ai: PlatformAISettings = {
    enabled: false,
    provider: '',
    model: '',
    base_url: '',
    allow_private: false,
    allowed_models: [],
    max_parallel: 0,
    parallel: 5,
    allow_org_provider: true,
    org_policy_version: 0,
    key_set: false,
    locked_by_environment: false,
    providers: ['claude', 'openai', 'gemini', 'openai_compatible'],
    version: 0,
  }
  it('is off by default and cannot be turned on without a model and key', async () => {
    render(<PlatformAIForm settings={ai} canEdit onSaved={() => {}} />)
    await userEvent.click(screen.getByRole('switch', { name: /Offer platform AI/ }))
    expect(screen.getByText(/Choose a provider and a model and set its key/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Save changes' })).toBeDisabled()
    await userEvent.type(screen.getByLabelText('Model'), 'claude-sonnet-4')
    await userEvent.type(screen.getByLabelText('API key'), 'sk-test-key-123456')
    expect(screen.getByRole('button', { name: 'Save changes' })).toBeEnabled()
  })

  it('takes a whole number from 1 to 100 as requests at the same time, or none', async () => {
    render(<PlatformAIForm settings={ai} canEdit onSaved={() => {}} />)
    const field = screen.getByLabelText('Requests at the same time')
    const save = () => screen.getByRole('button', { name: 'Save changes' })
    for (const [value, valid] of [
      ['8', true],
      ['0', false],
      ['101', false],
      ['2.5', false],
      ['100', true],
    ] as const) {
      await userEvent.clear(field)
      await userEvent.type(field, value)
      if (valid) expect(save(), value).toBeEnabled()
      else expect(save(), value).toBeDisabled()
    }
  })

  it('an OpenAI-compatible server needs a base URL and no key; the private toggle is shown only for it', async () => {
    const compat = { ...ai, provider: 'openai_compatible' }
    render(<PlatformAIForm settings={compat} canEdit onSaved={() => {}} />)
    expect(screen.getByRole('switch', { name: /Allow private addresses/ })).toBeInTheDocument()
    await userEvent.click(screen.getByRole('switch', { name: /Offer platform AI/ }))
    await userEvent.type(screen.getByLabelText('Model'), 'llama3')
    expect(screen.getByText(/Choose a model and a base URL/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Save changes' })).toBeDisabled()
    await userEvent.type(screen.getByLabelText('Base URL'), 'http://10.0.0.5:11434/v1')
    expect(screen.getByRole('button', { name: 'Save changes' })).toBeEnabled()
  })

  it("saves the policy on organizations' own providers with a reason", async () => {
    vi.mocked(saveOrgAIPolicy).mockResolvedValue({ allow_org_provider: false, version: 1 })
    render(<PlatformAIForm settings={ai} canEdit onSaved={() => {}} />)
    await userEvent.click(
      screen.getByRole('switch', { name: /Allow organizations to use their own provider/ })
    )
    await userEvent.click(screen.getByRole('button', { name: 'Save policy' }))
    await userEvent.type(screen.getByLabelText('Reason'), 'security review')
    await userEvent.click(screen.getByRole('button', { name: 'Change policy' }))
    await waitFor(() =>
      expect(saveOrgAIPolicy).toHaveBeenCalledWith({
        allow_org_provider: false,
        reason: 'security review',
        version: 0,
      })
    )
  })

  it('has no private toggle for a hosted provider', () => {
    render(<PlatformAIForm settings={{ ...ai, provider: 'claude' }} canEdit onSaved={() => {}} />)
    expect(
      screen.queryByRole('switch', { name: /Allow private addresses/ })
    ).not.toBeInTheDocument()
  })
})

describe('Deployment region', () => {
  const base: RegionSettings = {
    region: '',
    source: 'none',
    locked_by_environment: false,
    env_var: 'DEPLOYMENT_REGION',
    settable: true,
  }
  const mockRegion = (r: RegionSettings) =>
    vi
      .mocked(useRegionSettings)
      .mockReturnValue({ data: r, isLoading: false, mutate: vi.fn() } as never)

  it('can be set once before the first organization, with a reason', async () => {
    mockRegion(base)
    vi.mocked(setRegion).mockResolvedValue({ ...base, region: 'eu-central', settable: false })
    render(<DeploymentRegionCard canEdit />)
    await userEvent.type(screen.getByLabelText('Region name'), 'eu-central')
    await userEvent.click(screen.getByRole('button', { name: 'Set the region' }))
    await userEvent.type(screen.getByLabelText('Reason'), 'EU data residency')
    expect(screen.getByRole('button', { name: 'Set region' })).toBeDisabled()
    await userEvent.type(screen.getByLabelText(/Type eu-central to confirm/), 'eu-central')
    await userEvent.click(screen.getByRole('button', { name: 'Set region' }))
    await waitFor(() =>
      expect(setRegion).toHaveBeenCalledWith({ region: 'eu-central', reason: 'EU data residency' })
    )
  })

  it('cannot be set once organizations exist or a region is fixed', () => {
    mockRegion({ ...base, settable: false })
    const { unmount } = render(<DeploymentRegionCard canEdit />)
    expect(screen.getByText(/Organizations already exist/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Set the region' })).not.toBeInTheDocument()
    unmount()
    mockRegion({ ...base, region: 'eu-central', source: 'console', settable: false })
    render(<DeploymentRegionCard canEdit />)
    expect(screen.getByText('eu-central')).toBeInTheDocument()
    expect(screen.getByText(/it cannot be changed/)).toBeInTheDocument()
  })
})
