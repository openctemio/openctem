import { describe, it, expect, vi, beforeEach } from 'vitest'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import {
  saveAlertWebhook,
  saveCaptcha,
  saveOrgAIPolicy,
  savePlatformAI,
  setRegion,
  testPlatformAI,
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

// Radix Select measures itself and scrolls; jsdom does neither.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver
Element.prototype.scrollIntoView ??= () => {}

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

  it('says at the field that one key alone is not enough and keeps Save off', async () => {
    render(
      <CaptchaSettingsForm
        settings={{ ...captcha, site_key: '', secret_set: false }}
        canEdit
        onSaved={() => {}}
      />
    )
    await userEvent.type(screen.getByLabelText('Site key (public)'), '0x4AAAAAAAnew')
    expect(screen.getByText(/Enter the secret key too/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Save changes/ })).toBeDisabled()
    await userEvent.clear(screen.getByLabelText('Site key (public)'))
    await userEvent.type(screen.getByLabelText('Secret key'), '0x4AAAAAAAsecret')
    expect(screen.getByText(/Enter the site key too/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Save changes/ })).toBeDisabled()
    expect(verifyCaptchaSecret).not.toHaveBeenCalled()
  })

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
    // Nothing is red before Save is pressed.
    expect(screen.queryByText('Enter the API key.')).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'Save changes' }))
    expect(screen.getByText('Enter the API key.')).toBeInTheDocument()
    expect(screen.getByText('Choose a model.')).toBeInTheDocument()
    expect(screen.getByLabelText('API key')).toHaveFocus()
    expect(screen.queryByLabelText('Reason')).toBeNull()
    await userEvent.type(screen.getByLabelText('API key'), 'sk-test-key-123456')
    await userEvent.type(screen.getByLabelText('Model'), 'claude-sonnet-4')
    await userEvent.click(screen.getByRole('button', { name: 'Save changes' }))
    expect(await screen.findByLabelText('Reason')).toBeInTheDocument()
  })

  it('takes a whole number from 1 to 100 as requests at the same time, or none', async () => {
    render(<PlatformAIForm settings={ai} canEdit onSaved={() => {}} />)
    await userEvent.click(screen.getByRole('button', { name: 'Advanced' }))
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
    expect(screen.queryByText('Choose a model.')).toBeNull()
    expect(screen.queryByText('Enter the base URL.')).toBeNull()
    await userEvent.type(screen.getByLabelText('Model'), 'llama3')
    await userEvent.click(screen.getByRole('button', { name: 'Save changes' }))
    expect(screen.queryByText('Choose a model.')).toBeNull()
    expect(screen.getByText('Enter the base URL.')).toBeInTheDocument()
    expect(screen.getByLabelText('Base URL')).toHaveFocus()
    await userEvent.type(screen.getByLabelText('Base URL'), 'http://10.0.0.5:11434/v1')
    expect(screen.queryByText('Enter the base URL.')).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'Save changes' }))
    expect(await screen.findByLabelText('Reason')).toBeInTheDocument()
  })

  it('has the save bar, and its room on a phone, after everything else on the page', async () => {
    const { container } = render(<PlatformAIForm settings={ai} canEdit onSaved={() => {}} />)
    await userEvent.type(screen.getByLabelText('Model'), 'claude-sonnet-4')
    expect(container.querySelector('[data-slot="settings-save-bar-space"]')).toBe(
      container.lastElementChild
    )
  })

  it('asks for the key again when the address, the sign-in or the authority changes', async () => {
    const saved = {
      ...ai,
      enabled: true,
      provider: 'anthropic_compatible',
      model: 'm',
      base_url: 'https://llm.example.com/v1',
      key_set: true,
    }
    render(<PlatformAIForm settings={saved} canEdit onSaved={() => {}} />)
    await userEvent.click(screen.getByRole('button', { name: 'Advanced' }))
    await userEvent.type(screen.getByLabelText('Requests a minute'), '10')
    expect(screen.getByRole('button', { name: 'Save changes' })).toBeEnabled()
    const share = screen.getByLabelText('Requests a minute for each organization')
    await userEvent.type(share, '11')
    expect(screen.getByRole('button', { name: 'Save changes' })).toBeDisabled()
    await userEvent.clear(share)
    await userEvent.type(screen.getByLabelText('Certificate authority'), 'PEM')
    await userEvent.click(screen.getByRole('button', { name: 'Save changes' }))
    expect(screen.getByText('Enter the key again.')).toBeInTheDocument()
    expect(screen.queryByLabelText('Reason')).toBeNull()
  })

  it('asks for the key again for other extra headers, and for them at another address', async () => {
    const saved = {
      ...ai,
      enabled: true,
      provider: 'openai_compatible',
      model: 'm',
      base_url: 'https://llm.example.com/v1',
      key_set: true,
      header_names: ['x-gateway-key'],
    }
    render(<PlatformAIForm settings={saved} canEdit onSaved={() => {}} />)
    await userEvent.click(screen.getByRole('button', { name: 'Advanced' }))
    await userEvent.click(screen.getByRole('button', { name: 'Change' }))
    await userEvent.type(screen.getByLabelText('Value 1'), 'pk-fake')
    expect(screen.getByText('Enter the key again.')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Keep the saved ones' }))
    expect(screen.queryByText('Enter the key again.')).not.toBeInTheDocument()

    await userEvent.type(screen.getByLabelText('Base URL'), '/other')
    await userEvent.type(screen.getByLabelText('API key'), 'sk-fake-0123456789')
    await userEvent.click(screen.getByRole('button', { name: 'Save changes' }))
    expect(screen.getByText(/Enter the extra headers again/)).toBeInTheDocument()
    expect(screen.queryByLabelText('Reason')).toBeNull()
  })

  it.each([
    ['missing_v1', /has no \/v1/],
    ['certificate', /Certificate authority, under Advanced/],
    ['connection_refused', /Check the port/],
    ['blocked_address', /turn on Allow private addresses/],
    ['something_newer', /said by the server/],
  ])('a failed test says what to do: %s', async (problem, text) => {
    vi.mocked(testPlatformAI).mockRejectedValue(
      new AdminApiError('said by the server', 502, 'SETTING_TEST_FAILED', { problem })
    )
    const saved = {
      ...ai,
      provider: 'openai_compatible',
      model: 'm',
      base_url: 'https://llm.example.com',
    }
    render(<PlatformAIForm settings={saved} canEdit onSaved={() => {}} />)
    await userEvent.click(screen.getByRole('button', { name: 'Test' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(text)
  })

  it('tests what is typed before it is saved, and says what the server does not do', async () => {
    vi.mocked(testPlatformAI).mockResolvedValue({ json_refused: true, usage_missing: true })
    const saved = {
      ...ai,
      provider: 'openai_compatible',
      model: 'm',
      base_url: 'https://llm.example.com/v1',
      key_set: true,
    }
    render(<PlatformAIForm settings={saved} canEdit onSaved={() => {}} />)
    await userEvent.type(screen.getByLabelText('Base URL'), '/x')
    // The saved key belongs to the other address.
    expect(screen.getByRole('button', { name: 'Test' })).toBeDisabled()
    await userEvent.type(screen.getByLabelText('API key'), 'sk-fake-0123456789')
    await userEvent.click(screen.getByRole('button', { name: 'Test' }))
    expect(await screen.findByText(/does not take the JSON option/)).toBeInTheDocument()
    expect(screen.getByText(/does not report tokens/)).toBeInTheDocument()
    expect(testPlatformAI).toHaveBeenCalledWith(
      expect.objectContaining({
        base_url: 'https://llm.example.com/v1/x',
        api_key: 'sk-fake-0123456789',
      })
    )
    expect(savePlatformAI).not.toHaveBeenCalled()
  })

  it('tests a server without a model and offers what it has', async () => {
    vi.mocked(testPlatformAI).mockResolvedValue({
      json_refused: false,
      usage_missing: false,
      choose_model: true,
      models: ['a', 'b'],
    })
    const saved = {
      ...ai,
      provider: 'openai_compatible',
      model: '',
      base_url: 'https://llm.example.com/v1',
    }
    render(<PlatformAIForm settings={saved} canEdit onSaved={() => {}} />)
    await userEvent.click(screen.getByRole('button', { name: 'Test' }))
    expect(await screen.findByText(/The address works/)).toBeInTheDocument()
    await userEvent.click(screen.getByLabelText('Model'))
    expect(screen.getAllByRole('option', { hidden: true }).map((o) => o.textContent)).toEqual([
      'a',
      'b',
    ])
  })

  it('says that the key may not list the models', async () => {
    vi.mocked(testPlatformAI).mockResolvedValue({
      choose_model: true,
      models: [],
      list_denied: true,
    })
    const saved = { ...ai, provider: 'openai_compatible', base_url: 'https://llm.example.com/v1' }
    render(<PlatformAIForm settings={saved} canEdit onSaved={() => {}} />)
    await userEvent.click(screen.getByLabelText('Model'))
    expect(await screen.findByText(/This key may not list the models/)).toBeInTheDocument()
  })

  it('reads the names of a provider by name, turned off and without a model', async () => {
    vi.mocked(testPlatformAI).mockResolvedValue({ choose_model: true, models: ['a', 'b'] })
    render(<PlatformAIForm settings={ai} canEdit onSaved={() => {}} />)
    const field = screen.getByLabelText('Model')
    vi.mocked(testPlatformAI).mockClear()
    await userEvent.click(field)
    expect(testPlatformAI).not.toHaveBeenCalled()
    await userEvent.type(screen.getByLabelText('API key'), 'sk-fake-0123456789')
    await userEvent.click(field)
    fireEvent.click(await screen.findByText('b'))
    expect(field).toHaveValue('b')
    expect(testPlatformAI).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({
        provider: 'claude',
        model: '',
        api_key: 'sk-fake-0123456789',
        models_only: true,
      })
    )
  })

  it('says in its own words why there are no names', async () => {
    vi.mocked(testPlatformAI).mockRejectedValue(
      new AdminApiError('said by the server', 502, 'SETTING_TEST_FAILED', {
        problem: 'connection_refused',
      })
    )
    const saved = { ...ai, provider: 'openai_compatible', base_url: 'https://llm.example.com/v1' }
    render(<PlatformAIForm settings={saved} canEdit onSaved={() => {}} />)
    await userEvent.click(screen.getByLabelText('Model'))
    expect(await screen.findByText(/Check the port/)).toHaveTextContent(/You can still type/)
  })

  it('offers the models when the one typed is not there', async () => {
    vi.mocked(testPlatformAI).mockRejectedValue(
      new AdminApiError('said by the server', 502, 'SETTING_TEST_FAILED', {
        problem: 'model_not_available',
        models: ['a', 7],
      })
    )
    const saved = {
      ...ai,
      provider: 'openai_compatible',
      model: 'gone',
      base_url: 'https://llm.example.com/v1',
    }
    render(<PlatformAIForm settings={saved} canEdit onSaved={() => {}} />)
    await userEvent.click(screen.getByRole('button', { name: 'Test' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(/does not have this model/)
    await userEvent.click(screen.getByLabelText('Model'))
    expect(screen.getAllByRole('option', { hidden: true }).map((o) => o.textContent)).toEqual(['a'])
  })

  it('takes the format the server speaks', async () => {
    vi.mocked(testPlatformAI).mockRejectedValue(
      new AdminApiError('said by the server', 502, 'SETTING_TEST_FAILED', {
        problem: 'wrong_address',
        models: [],
        format: 'anthropic_compatible',
      })
    )
    const saved = {
      ...ai,
      providers: ['openai_compatible', 'anthropic_compatible'],
      provider: 'openai_compatible',
      model: 'm',
      base_url: 'https://llm.example.com/v1',
      key_set: false,
    }
    render(<PlatformAIForm settings={saved} canEdit onSaved={() => {}} />)
    await userEvent.type(screen.getByLabelText('API key'), 'sk-fake-0123456789')
    await userEvent.click(screen.getByRole('button', { name: 'Test' }))
    expect(await screen.findByText(/It is now selected/)).toBeInTheDocument()
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
    expect(screen.getByRole('combobox', { name: 'Provider' })).toHaveTextContent(
      'Anthropic-compatible server'
    )
    expect(screen.getByLabelText('API key')).toHaveValue('sk-fake-0123456789')
    expect(savePlatformAI).not.toHaveBeenCalled()
  })

  it('a ready-made provider takes nothing along from a private server', async () => {
    const saved = {
      ...ai,
      providers: ['claude', 'openai_compatible'],
      provider: 'openai_compatible',
      model: 'm',
      base_url: 'http://10.0.0.5:8000/v1',
      allow_private: true,
      sign_in: 'none',
      ca_pem: 'PEM',
      key_set: false,
    }
    vi.mocked(testPlatformAI).mockResolvedValue({ json_refused: false, usage_missing: false })
    render(<PlatformAIForm settings={saved} canEdit onSaved={() => {}} />)
    await userEvent.click(screen.getByRole('combobox', { name: 'Provider' }))
    await userEvent.click(await screen.findByRole('option', { name: 'Azure OpenAI' }))
    await userEvent.type(screen.getByLabelText('Azure resource name'), 'team-1')
    await userEvent.type(screen.getByLabelText('API key'), 'az-fake-0123456789')
    expect(screen.getByRole('switch', { name: /Allow private addresses/ })).not.toBeChecked()
    await userEvent.click(screen.getByRole('button', { name: 'Test' }))
    expect(testPlatformAI).toHaveBeenCalledWith(
      expect.objectContaining({
        provider: 'openai_compatible',
        base_url: 'https://team-1.openai.azure.com/openai/v1',
        allow_private: false,
        sign_in: 'api-key',
        ca_pem: '',
      })
    )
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
