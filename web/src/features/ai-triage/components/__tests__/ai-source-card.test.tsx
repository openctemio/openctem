import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { SettingsSaveScope } from '@/features/shared/components/settings-save-scope'
import { AISourceCard } from '../ai-source-card'
import type { AISettings } from '../../api/use-ai-settings'

// Radix Select and RadioGroup measure themselves; jsdom has no ResizeObserver.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver
Element.prototype.scrollIntoView ??= () => {}
Element.prototype.hasPointerCapture ??= () => false
Element.prototype.releasePointerCapture ??= () => {}

const update = vi.fn()
const testProvider = vi.fn()
const toastError = vi.fn()
const toastSuccess = vi.fn()

vi.mock('sonner', () => ({
  toast: {
    success: (...a: unknown[]) => toastSuccess(...a),
    error: (...a: unknown[]) => toastError(...a),
  },
}))
vi.mock('../../api/use-ai-settings', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../api/use-ai-settings')>()),
  updateAISettings: (...a: unknown[]) => update(...a),
  testAIProvider: (...a: unknown[]) => testProvider(...a),
}))

const base: AISettings = {
  enabled: true,
  source: 'platform',
  provider: '',
  base_url: '',
  model: '',
  key: { set: false },
  own_provider_allowed: true,
  providers: ['claude', 'openai', 'gemini', 'openai_compatible', 'anthropic_compatible'],
}

const gateway: AISettings = {
  ...base,
  source: 'own',
  provider: 'openai_compatible',
  base_url: 'https://llm.example.com/v1',
  model: 'llama3',
  key: { set: true, last4: '6789' },
}
// jsdom has no layout: the popover takes its field for scrolled away and hides the list.
const names = () => screen.queryAllByRole('option', { hidden: true }).map((o) => o.textContent)
const pressSave = () => userEvent.click(screen.getByRole('button', { name: /Save changes/ }))
const openAdvanced = () => userEvent.click(screen.getByRole('button', { name: 'Advanced' }))

describe('AI source', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('has three sources and no provider form until Own provider is chosen', async () => {
    render(<AISourceCard settings={base} canEdit onSaved={vi.fn()} />)
    expect(screen.getByRole('radio', { name: /Platform AI/ })).toBeChecked()
    expect(screen.getByRole('radio', { name: /Own provider/ })).toBeInTheDocument()
    expect(screen.getByRole('radio', { name: /Off/ })).toBeInTheDocument()
    expect(screen.queryByLabelText('API key')).not.toBeInTheDocument()
    await userEvent.click(screen.getByRole('radio', { name: /Own provider/ }))
    expect(screen.getByLabelText('API key')).toHaveAttribute('type', 'password')
  })

  it('shows a saved key only as set, last four and date, never the key', () => {
    render(
      <AISourceCard
        settings={{
          ...base,
          source: 'own',
          provider: 'openai',
          model: 'gpt-4o',
          key: { set: true, last4: '6789', updated_at: '2026-10-19T00:00:00Z' },
        }}
        canEdit
        onSaved={vi.fn()}
      />
    )
    expect(screen.getByText(/ends in 6789/)).toBeInTheDocument()
    expect(screen.getByLabelText('API key')).toHaveValue('')
    expect(screen.getByRole('button', { name: 'Test connection' })).toBeEnabled()
  })

  it('asks for provider, address, key and model, in this order', () => {
    render(<AISourceCard settings={gateway} canEdit onSaved={vi.fn()} />)
    const order = ['Provider', 'Base URL', 'API key', 'Model'].map((l) => screen.getByLabelText(l))
    order.slice(1).forEach((el, i) => {
      expect(order[i].compareDocumentPosition(el)).toBe(Node.DOCUMENT_POSITION_FOLLOWING)
    })
  })

  it('a fresh form is not red; a field left empty is, and only that one', async () => {
    render(
      <AISourceCard
        settings={{ ...base, source: 'own', provider: 'openai_compatible' }}
        canEdit
        onSaved={vi.fn()}
      />
    )
    const model = screen.getByLabelText('Model')
    const address = screen.getByLabelText('Base URL')
    for (const field of [model, address]) expect(field).not.toBeInvalid()
    await userEvent.click(address)
    await userEvent.click(screen.getByLabelText('API key'))
    expect(address).toHaveAccessibleDescription(/Enter the base URL\./)
    expect(model).not.toBeInvalid()
    await userEvent.type(address, 'https://llm.example.com/v1')
    expect(screen.queryByText('Enter the base URL.')).toBeNull()
    expect(address).not.toBeInvalid()
  })

  it('Save with something missing saves nothing, names it and goes there', async () => {
    render(
      <SettingsSaveScope>
        <AISourceCard settings={base} canEdit onSaved={vi.fn()} />
      </SettingsSaveScope>
    )
    await userEvent.click(screen.getByRole('radio', { name: /Own provider/ }))
    expect(screen.queryByText('Choose a provider.')).toBeNull()
    await pressSave()
    expect(screen.getByText('Choose a provider.')).toBeInTheDocument()
    await waitFor(() => expect(screen.getByRole('combobox', { name: 'Provider' })).toHaveFocus())
    await userEvent.click(screen.getByRole('combobox', { name: 'Provider' }))
    await userEvent.click(await screen.findByRole('option', { name: 'OpenAI-compatible server' }))
    await userEvent.type(screen.getByLabelText('Base URL'), 'https://llm.example.com/v1')
    await pressSave()
    await waitFor(() => expect(screen.getByLabelText('Model')).toHaveFocus())
    expect(screen.getByLabelText('Model')).toHaveAccessibleDescription(/Choose a model\./)
    expect(update).not.toHaveBeenCalled()
  })

  it('says what happens to the key, at its field', async () => {
    render(<AISourceCard settings={base} canEdit onSaved={vi.fn()} />)
    await userEvent.click(screen.getByRole('radio', { name: /Own provider/ }))
    expect(screen.getByLabelText('API key')).toHaveAccessibleDescription(
      'Stored encrypted, used only for this provider and never shown again.'
    )
    expect(screen.queryByText(/never sees your key/)).toBeNull()
  })

  it('saves an OpenAI-compatible provider with a base URL and no key', async () => {
    const onSaved = vi.fn()
    update.mockResolvedValue({ ...base, source: 'own' })
    render(
      <AISourceCard
        settings={{ ...base, source: 'own', provider: 'openai_compatible' }}
        canEdit
        onSaved={onSaved}
      />
    )
    // Nothing changed yet: no save bar, no idle Save.
    expect(screen.queryByRole('button', { name: /Save changes/ })).toBeNull()
    await userEvent.type(screen.getByLabelText('Model'), 'llama3')
    await userEvent.type(screen.getByLabelText('Base URL'), 'https://llm.example.com/v1')
    await userEvent.click(screen.getByRole('button', { name: /Save changes/ }))
    await waitFor(() =>
      expect(update).toHaveBeenCalledWith({
        source: 'own',
        provider: 'openai_compatible',
        base_url: 'https://llm.example.com/v1',
        model: 'llama3',
      })
    )
    expect(onSaved).toHaveBeenCalled()
  })

  it('takes the number of requests at the same time, empty for the default', async () => {
    update.mockResolvedValue(base)
    const own: AISettings = {
      ...base,
      source: 'own',
      provider: 'openai_compatible',
      base_url: 'https://llm.example.com/v1',
      model: 'llama3',
      max_parallel: 4,
    }
    render(<AISourceCard settings={own} canEdit onSaved={vi.fn()} />)
    await openAdvanced()
    const field = screen.getByLabelText('Requests at the same time')
    expect(field).toHaveValue(4)
    expect(field).toHaveAttribute('placeholder', 'Automatic')
    await userEvent.clear(field)
    await userEvent.type(field, '0')
    expect(screen.getByRole('button', { name: /Save changes/ })).toBeDisabled()
    await userEvent.clear(field)
    await userEvent.click(screen.getByRole('button', { name: /Save changes/ }))
    await waitFor(() =>
      expect(update).toHaveBeenCalledWith(expect.objectContaining({ max_parallel: 0 }))
    )
  })

  it('says after a save that the permissions of the old connection are off', async () => {
    update.mockResolvedValue({ ...gateway, model: 'llama4', permissions_ended: ['evidence'] })
    render(<AISourceCard settings={gateway} canEdit onSaved={vi.fn()} />)
    await userEvent.type(screen.getByLabelText('Model'), 'x')
    await userEvent.click(screen.getByRole('button', { name: /Save changes/ }))
    await waitFor(() =>
      expect(toastSuccess).toHaveBeenCalledWith('AI source saved', {
        description:
          'What you allowed for the old connection is off. Choose again for the new one.',
      })
    )
  })

  it('a typed 0 is an unsaved change that can be discarded, not ignored', async () => {
    render(<AISourceCard settings={gateway} canEdit onSaved={vi.fn()} />)
    await openAdvanced()
    await userEvent.type(screen.getByLabelText('Requests at the same time'), '0')
    expect(screen.getByRole('button', { name: /Save changes/ })).toBeDisabled()
    expect(screen.getByRole('button', { name: /Discard/ })).toBeEnabled()
  })

  it('sends a typed key once and does not keep it in the form after saving', async () => {
    update.mockResolvedValue({
      ...base,
      source: 'own',
      provider: 'openai',
      key: { set: true, last4: '6789' },
    })
    const { rerender } = render(
      <AISourceCard
        settings={{ ...base, source: 'own', provider: 'openai' }}
        canEdit
        onSaved={vi.fn()}
      />
    )
    await userEvent.type(screen.getByLabelText('API key'), 'sk-fake-secret-0123456789')
    await userEvent.click(screen.getByRole('button', { name: /Save changes/ }))
    await waitFor(() =>
      expect(update).toHaveBeenCalledWith(
        expect.objectContaining({ api_key: 'sk-fake-secret-0123456789' })
      )
    )
    rerender(
      <AISourceCard
        settings={{ ...base, source: 'own', provider: 'openai', key: { set: true, last4: '6789' } }}
        canEdit
        onSaved={vi.fn()}
      />
    )
    expect(screen.getByLabelText('API key')).toHaveValue('')
  })

  it('tests the connection and says why it failed with a translated message', async () => {
    testProvider.mockResolvedValue({ ok: false, code: 'blocked_address' })
    render(
      <AISourceCard
        settings={{
          ...base,
          source: 'own',
          provider: 'openai_compatible',
          base_url: 'https://x.example.com/v1',
          model: 'm',
        }}
        canEdit
        onSaved={vi.fn()}
      />
    )
    await userEvent.click(screen.getByRole('button', { name: 'Test connection' }))
    expect(await screen.findByText(/This address cannot be used/)).toBeInTheDocument()
    expect(testProvider).toHaveBeenCalledWith({
      provider: 'openai_compatible',
      base_url: 'https://x.example.com/v1',
      model: 'm',
    })
  })

  it('an unsaved provider change needs a new key (the saved key is not carried over)', async () => {
    render(
      <SettingsSaveScope>
        <AISourceCard
          settings={{
            ...base,
            source: 'own',
            provider: 'openai',
            key: { set: true, last4: '6789' },
          }}
          canEdit
          onSaved={vi.fn()}
        />
      </SettingsSaveScope>
    )
    await userEvent.click(screen.getByRole('combobox', { name: 'Provider' }))
    await userEvent.click(await screen.findByRole('option', { name: 'Google Gemini' }))
    expect(screen.getByText(/saved key belongs to the previous provider/)).toBeInTheDocument()
    await pressSave()
    expect(screen.getByText('Enter the key again.')).toBeInTheDocument()
    await waitFor(() => expect(screen.getByLabelText('API key')).toHaveFocus())
    expect(update).not.toHaveBeenCalled()
  })

  it('keeps the limits and the sign-in under Advanced, and sends only what changed', async () => {
    update.mockResolvedValue(gateway)
    render(<AISourceCard settings={gateway} canEdit onSaved={vi.fn()} />)
    expect(screen.queryByLabelText('Requests a minute')).not.toBeInTheDocument()
    await openAdvanced()
    await userEvent.type(screen.getByLabelText('Requests a minute'), '120')
    const time = screen.getByLabelText('Time for an answer, in seconds')
    await userEvent.type(time, '9')
    expect(screen.getByText('A whole number from 10 to 600.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Save changes/ })).toBeDisabled()
    await userEvent.clear(time)
    await userEvent.type(time, '300')
    await userEvent.click(screen.getByRole('button', { name: /Save changes/ }))
    await waitFor(() =>
      expect(update).toHaveBeenCalledWith({
        source: 'own',
        provider: 'openai_compatible',
        base_url: 'https://llm.example.com/v1',
        model: 'llama3',
        calls_per_minute: 120,
        answer_seconds: 300,
      })
    )
  })

  it('asks for the key again for another address or sign-in, unless no key is used', async () => {
    render(<AISourceCard settings={gateway} canEdit onSaved={vi.fn()} />)
    const save = () => screen.getByRole('button', { name: /Save changes/ })
    const address = screen.getByLabelText('Base URL')
    await userEvent.clear(address)
    await userEvent.type(address, 'https://other.example.com/v1')
    await userEvent.click(save())
    expect(screen.getByText('Enter the key again.')).toBeInTheDocument()
    expect(update).not.toHaveBeenCalled()
    await userEvent.type(screen.getByLabelText('API key'), 'sk-fake-0123456789')
    expect(screen.queryByText('Enter the key again.')).toBeNull()
    await userEvent.clear(screen.getByLabelText('API key'))
    await openAdvanced()
    await userEvent.click(screen.getByRole('combobox', { name: 'Sign-in' }))
    await userEvent.click(await screen.findByRole('option', { name: 'No key' }))
    expect(screen.queryByText('Enter the key again.')).toBeNull()
    expect(screen.getByLabelText('API key')).toBeDisabled()
  })

  it('says where requests go and that another model ends real data', async () => {
    render(
      <AISourceCard
        settings={{ ...gateway, provider: 'anthropic_compatible' }}
        canEdit
        onSaved={vi.fn()}
      />
    )
    expect(
      screen.getByText('Requests go to https://llm.example.com/v1/messages')
    ).toBeInTheDocument()
    expect(screen.queryByText(/turns off sending it real data/)).not.toBeInTheDocument()
    await userEvent.type(screen.getByLabelText('Model'), '-2')
    expect(screen.getByText(/turns off sending it real data/)).toBeInTheDocument()
  })

  it('shows saved extra headers by name, and asks for them again for another address', async () => {
    const saved = { ...gateway, header_names: ['x-gateway-key'] }
    update.mockResolvedValue(saved)
    render(<AISourceCard settings={saved} canEdit onSaved={vi.fn()} />)
    await openAdvanced()
    expect(screen.getByText('Saved: x-gateway-key')).toBeInTheDocument()

    await userEvent.type(screen.getByLabelText('Base URL'), '/other')
    await userEvent.type(screen.getByLabelText('API key'), 'sk-fake-0123456789')
    expect(screen.queryByText(/Enter the extra headers again/)).toBeNull()
    await pressSave()
    expect(screen.getByText(/Enter the extra headers again/)).toBeInTheDocument()
    expect(update).not.toHaveBeenCalled()

    await userEvent.click(screen.getByRole('button', { name: 'Change' }))
    expect(screen.getByLabelText('Header name 1')).toHaveValue('x-gateway-key')
    expect(screen.getByLabelText('Value 1')).toHaveValue('')
    await userEvent.type(screen.getByLabelText('Value 1'), 'pk-fake')
    await userEvent.click(screen.getByRole('button', { name: /Save changes/ }))
    await waitFor(() =>
      expect(update).toHaveBeenCalledWith(
        expect.objectContaining({ headers: { 'x-gateway-key': 'pk-fake' } })
      )
    )
  })

  it('says what a new header row needs, and calls it a mistake only once something is typed', async () => {
    render(<AISourceCard settings={gateway} canEdit onSaved={vi.fn()} />)
    await openAdvanced()
    await userEvent.click(screen.getByRole('button', { name: 'Add a header' }))
    const text = () => screen.getByText(/Each header needs its own name/)
    expect(text()).not.toHaveClass('text-destructive')
    expect(screen.getByRole('button', { name: /Save changes/ })).toBeDisabled()
    await userEvent.type(screen.getByLabelText('Header name 1'), 'x-route')
    expect(text()).toHaveClass('text-destructive')
    await userEvent.type(screen.getByLabelText('Value 1'), 'a')
    expect(screen.queryByText(/Each header needs its own name/)).not.toBeInTheDocument()
  })

  it('takes the authority of a private certificate, with the key again, and shows the saved one', async () => {
    const saved = {
      ...gateway,
      key: { set: true, last4: '6789' },
      ca_pem: 'OLD',
      authorities: [
        { name: 'CN=Example Root', expires_on: '2031-05-04', expired: false },
        { name: 'CN=Old Root', expires_on: '2020-05-04', expired: true },
      ],
    }
    update.mockResolvedValue(saved)
    render(<AISourceCard settings={saved} canEdit onSaved={vi.fn()} />)
    await openAdvanced()
    expect(screen.getByText(/CN=Example Root, valid until/)).toBeInTheDocument()
    expect(screen.getByText(/CN=Old Root, expired on/)).toBeInTheDocument()
    await userEvent.type(screen.getByLabelText('Certificate authority'), 'NEW')
    await pressSave()
    expect(screen.getByText('Enter the key again.')).toBeInTheDocument()
    await userEvent.type(screen.getByLabelText('API key'), 'sk-fake-0123456789')
    await userEvent.click(screen.getByRole('button', { name: /Save changes/ }))
    await waitFor(() =>
      expect(update).toHaveBeenCalledWith(expect.objectContaining({ ca_pem: 'OLDNEW' }))
    )
  })

  it('a passed test still says what the server does not do', async () => {
    testProvider.mockResolvedValue({
      ok: true,
      code: 'ok',
      json_refused: true,
      usage_missing: true,
    })
    render(<AISourceCard settings={gateway} canEdit onSaved={vi.fn()} />)
    await userEvent.click(screen.getByRole('button', { name: 'Test connection' }))
    expect(await screen.findByText(/Connected/)).toBeInTheDocument()
    expect(screen.getByText(/does not take the JSON option/)).toBeInTheDocument()
    expect(screen.getByText(/does not report tokens/)).toBeInTheDocument()
  })

  it('offers the models of the server, for this address only', async () => {
    testProvider.mockResolvedValue({
      ok: false,
      code: 'choose_model',
      models: ['org/large', 'org/small'],
    })
    render(<AISourceCard settings={{ ...gateway, model: '' }} canEdit onSaved={vi.fn()} />)
    await userEvent.click(screen.getByRole('button', { name: 'Test connection' }))
    expect(await screen.findByText(/The address works/)).toBeInTheDocument()
    const field = screen.getByLabelText('Model')
    await userEvent.click(field)
    expect(names()).toEqual(['org/large', 'org/small'])
    expect(testProvider).toHaveBeenCalledTimes(1)
    await userEvent.type(field, 'org/small')
    expect(field).toHaveValue('org/small')
    await userEvent.type(screen.getByLabelText('Base URL'), '/other')
    // The saved key is not for this address: nothing is read.
    await userEvent.click(field)
    expect(names()).toEqual([])
    expect(testProvider).toHaveBeenCalledTimes(1)
  })

  it('takes the only model of the server, and says when a finding does not fit', async () => {
    testProvider.mockResolvedValue({
      ok: true,
      code: 'ok',
      model: 'only',
      models: ['only'],
      window: 'too_small',
    })
    render(<AISourceCard settings={{ ...gateway, model: '' }} canEdit onSaved={vi.fn()} />)
    await userEvent.click(screen.getByRole('button', { name: 'Test connection' }))
    expect(await screen.findByText(/as long as a typical finding/)).toBeInTheDocument()
    expect(screen.getByLabelText('Model')).toHaveValue('only')
  })

  it('asks for the name when the server has no list', async () => {
    testProvider.mockResolvedValue({ ok: false, code: 'choose_model', models: [] })
    render(<AISourceCard settings={{ ...gateway, model: '' }} canEdit onSaved={vi.fn()} />)
    await userEvent.click(screen.getByRole('button', { name: 'Test connection' }))
    expect(await screen.findByText(/does not list its models/)).toBeInTheDocument()
  })

  it('takes the format the server speaks and keeps the typed key', async () => {
    testProvider.mockResolvedValue({
      ok: false,
      code: 'wrong_address',
      format: 'anthropic_compatible',
      models: [],
    })
    const settings = { ...gateway, provider: 'openai_compatible' as const }
    render(<AISourceCard settings={settings} canEdit onSaved={vi.fn()} />)
    await userEvent.type(screen.getByLabelText('API key'), 'sk-fake-0123456789')
    await userEvent.click(screen.getByRole('button', { name: 'Test connection' }))
    expect(await screen.findByText(/It is now selected/)).toBeInTheDocument()
    expect(screen.queryByText(/Nothing answers at this address/)).not.toBeInTheDocument()
    expect(screen.getByRole('combobox', { name: 'Provider' })).toHaveTextContent(
      'Anthropic-compatible server'
    )
    expect(screen.getByLabelText('API key')).toHaveValue('sk-fake-0123456789')
    expect(screen.getByLabelText('Base URL')).toHaveValue(settings.base_url)
    expect(update).not.toHaveBeenCalled()
  })

  it('reads the names with the values of the form, without a question, when the list is opened', async () => {
    testProvider.mockResolvedValue({ ok: false, code: 'choose_model', models: ['a', 'b'] })
    render(<AISourceCard settings={gateway} canEdit onSaved={vi.fn()} />)
    const address = screen.getByLabelText('Base URL')
    await userEvent.clear(address)
    await userEvent.type(address, 'https://other.example.com/v1')
    await userEvent.type(screen.getByLabelText('API key'), 'sk-fake-0123456789')
    expect(testProvider).not.toHaveBeenCalled()
    await userEvent.click(screen.getByLabelText('Model'))
    expect(await screen.findByText('b')).toBeInTheDocument()
    expect(testProvider).toHaveBeenCalledExactlyOnceWith({
      provider: 'openai_compatible',
      base_url: 'https://other.example.com/v1',
      api_key: 'sk-fake-0123456789',
      models_only: true,
    })
    expect(screen.getByLabelText('Model')).toHaveValue('llama3')
  })

  it.each([
    ['auth_failed', /refused the key/],
    ['blocked_address', /cannot be used/],
    ['timeout', /did not answer in time/],
  ])('says why there are no names, and takes a typed one: %s', async (code, text) => {
    testProvider.mockResolvedValue({ ok: false, code, models: [] })
    render(<AISourceCard settings={{ ...gateway, model: '' }} canEdit onSaved={vi.fn()} />)
    const field = screen.getByLabelText('Model')
    await userEvent.click(field)
    expect(await screen.findByText(text)).toHaveTextContent(/You can still type the name\./)
    await userEvent.type(field, 'mine')
    expect(field).toHaveValue('mine')
    expect(testProvider).toHaveBeenCalledTimes(1)
  })

  it('says that the key may not list the models, at the field and after a test', async () => {
    testProvider.mockResolvedValue({
      ok: false,
      code: 'choose_model',
      models: [],
      list_denied: true,
    })
    render(<AISourceCard settings={{ ...gateway, model: '' }} canEdit onSaved={vi.fn()} />)
    await userEvent.click(screen.getByLabelText('Model'))
    expect(await screen.findByText(/This key may not list the models/)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Test connection' }))
    await waitFor(() =>
      expect(screen.getAllByText(/This key may not list the models/)).toHaveLength(2)
    )
  })

  it('a removed key is not used to test or to read the names', async () => {
    testProvider.mockResolvedValue({ ok: false, code: 'choose_model', models: [] })
    render(<AISourceCard settings={gateway} canEdit onSaved={vi.fn()} />)
    await userEvent.click(screen.getByRole('checkbox', { name: 'Remove the saved key' }))
    await userEvent.click(screen.getByRole('button', { name: 'Test connection' }))
    expect(testProvider).toHaveBeenCalledWith(expect.objectContaining({ api_key: '' }))
  })

  it('a test that ends later keeps the name typed meanwhile', async () => {
    let answer: (v: unknown) => void = () => {}
    testProvider.mockReturnValue(new Promise((done) => (answer = done)))
    render(<AISourceCard settings={{ ...gateway, model: '' }} canEdit onSaved={vi.fn()} />)
    await userEvent.click(screen.getByRole('button', { name: 'Test connection' }))
    await userEvent.type(screen.getByLabelText('Model'), 'mine')
    answer({ ok: true, code: 'ok', model: 'only', models: ['only'] })
    expect(await screen.findByText(/Connected/)).toBeInTheDocument()
    expect(screen.getByLabelText('Model')).toHaveValue('mine')
  })

  it('disables Own provider when the platform forbids it, and warns when it was in use', () => {
    const { unmount } = render(
      <AISourceCard settings={{ ...base, own_provider_allowed: false }} canEdit onSaved={vi.fn()} />
    )
    expect(screen.getByRole('radio', { name: /Own provider/ })).toBeDisabled()
    unmount()
    render(
      <AISourceCard
        settings={{ ...base, source: 'own', provider: 'openai', own_provider_allowed: false }}
        canEdit
        onSaved={vi.fn()}
      />
    )
    expect(screen.getByRole('alert')).toHaveTextContent(/no longer allows own providers/)
  })

  it('is read-only without permission', () => {
    render(
      <AISourceCard
        settings={{ ...base, source: 'own', provider: 'openai' }}
        canEdit={false}
        onSaved={vi.fn()}
      />
    )
    expect(screen.queryByRole('button', { name: /Save changes/ })).not.toBeInTheDocument()
    expect(screen.getByLabelText('API key')).toBeDisabled()
  })

  describe('ready-made providers', () => {
    const choose = async (name: string) => {
      await userEvent.click(screen.getByRole('combobox', { name: 'Provider' }))
      await userEvent.click(await screen.findByRole('option', { name }))
    }

    it('fills in the format and the address, and needs the key again', async () => {
      update.mockResolvedValue(gateway)
      render(<AISourceCard settings={gateway} canEdit onSaved={vi.fn()} />)
      await choose('Groq')
      expect(screen.queryByLabelText('Base URL')).not.toBeInTheDocument()
      expect(
        screen.getByText('Requests go to https://api.groq.com/openai/v1/chat/completions')
      ).toBeInTheDocument()
      await pressSave()
      expect(update).not.toHaveBeenCalled()
      await userEvent.type(screen.getByLabelText('API key'), 'gsk-fake-0123456789')
      await userEvent.click(screen.getByRole('button', { name: /Save changes/ }))
      await waitFor(() =>
        expect(update).toHaveBeenCalledWith({
          source: 'own',
          provider: 'openai_compatible',
          base_url: 'https://api.groq.com/openai/v1',
          model: 'llama3',
          api_key: 'gsk-fake-0123456789',
        })
      )
    })

    it('shows the name of a saved one, and the address again for a server of one’s own', async () => {
      render(
        <AISourceCard
          settings={{ ...gateway, base_url: 'https://api.mistral.ai/v1' }}
          canEdit
          onSaved={vi.fn()}
        />
      )
      expect(screen.getByRole('combobox', { name: 'Provider' })).toHaveTextContent('Mistral')
      expect(screen.queryByText(/can expire/)).not.toBeInTheDocument()
      await choose('OpenAI-compatible server')
      expect(screen.getByLabelText('Base URL')).toHaveValue('https://api.mistral.ai/v1')
    })

    it('asks for the region only, and says that the key can expire', async () => {
      render(<AISourceCard settings={gateway} canEdit onSaved={vi.fn()} />)
      await choose('Amazon Bedrock')
      expect(screen.getByText(/Only an API key works for now, and it can expire/)).toBeVisible()
      await userEvent.type(screen.getByLabelText('API key'), 'bedrock-fake-0123456789')
      expect(screen.queryByText('Required.')).toBeNull()
      await pressSave()
      expect(update).not.toHaveBeenCalled()
      expect(screen.getByLabelText('AWS region')).toHaveAccessibleDescription(/Required\./)
      await userEvent.type(screen.getByLabelText('AWS region'), 'x.example.com/')
      expect(screen.getByText('Letters, digits and - only.')).toBeInTheDocument()
      await pressSave()
      expect(update).not.toHaveBeenCalled()
      await userEvent.clear(screen.getByLabelText('AWS region'))
      await userEvent.type(screen.getByLabelText('AWS region'), 'eu-west-1')
      expect(
        screen.getByText('bedrock-runtime.eu-west-1.amazonaws.com', { exact: false })
      ).toBeInTheDocument()
      expect(screen.getByRole('button', { name: /Save changes/ })).toBeEnabled()
    })

    it('offers none whose format the server does not know', async () => {
      render(<AISourceCard settings={gateway} canEdit onSaved={vi.fn()} />)
      await userEvent.click(screen.getByRole('combobox', { name: 'Provider' }))
      expect(await screen.findByRole('option', { name: 'Azure OpenAI' })).toBeInTheDocument()
      expect(screen.queryByRole('option', { name: 'Vertex AI' })).not.toBeInTheDocument()
    })
  })
})
