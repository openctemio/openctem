import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { toast } from 'sonner'

import AISettingsPage from '../page'

const { router } = vi.hoisted(() => ({ router: { replace: vi.fn(), push: vi.fn() } }))

let canEdit = true
let canLimit = true
let queue: Record<string, unknown> = { paused: false, may_continue: true }
const mutateQueue = vi.fn()
const pause = vi.fn()
const readSettings = vi.fn()
let perms: string[] = ['ai_settings:read', 'ai_knowledge:read', 'audit:read']
const base = {
  enabled: false,
  source: 'platform',
  provider: '',
  base_url: '',
  model: '',
  key: { set: false },
  own_provider_allowed: true,
  providers: ['claude', 'openai', 'gemini', 'openai_compatible'],
}
let settings: Record<string, unknown> = { ...base }
let reason: string | undefined
let platformConfigured = true
let limit = 0
let used = 0
const update = vi.fn()
const limits = { per_hour: 20, per_day: 100, paused: false }
let autonomy = limits
const updateAutonomy = vi.fn()
const mutateAutonomy = vi.fn()
const mutateSettings = vi.fn()
const asking = {
  enabled: false,
  ceiling: 'internal',
  keep_prompts: false,
  retention_days: 30,
  hourly_limit: 30,
  daily_limit: 200,
}
let assistant = asking
const saveAssistant = vi.fn()
const mutateAssistant = vi.fn()

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('@/lib/permissions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/permissions')>()),
  useCanMutate: (key: string) =>
    key === 'PUT /api/v1/organization/settings/ai' ? canEdit : canEdit || canLimit,
  useHasPermission: (p: string) => perms.includes(p),
}))
vi.mock('next/navigation', async (importOriginal) => ({
  ...(await importOriginal<typeof import('next/navigation')>()),
  useRouter: () => router,
}))
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({
  useTenantModules: () => ({ moduleIds: ['audit', 'ai_triage'], isLoading: false }),
}))
vi.mock('@/features/ai-triage/components/ai-activity-card', () => ({
  AIActivityCard: () => <p>activity-card</p>,
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', slug: 'acme', role: 'owner' } }),
}))
vi.mock('@/features/ai-triage/api/use-ai-settings', () => ({
  useAISettings: (on: boolean) => {
    readSettings(on)
    return { data: on ? settings : undefined, isLoading: false, mutate: mutateSettings }
  },
  updateAISettings: (...a: unknown[]) => update(...a),
}))
vi.mock('@/features/ai-triage/api/use-ai-masking', async (orig) => ({
  ...(await orig<typeof import('@/features/ai-triage/api/use-ai-masking')>()),
  useAIMasking: () => ({ data: null, mutate: vi.fn() }),
}))
vi.mock('@/features/ai-triage/api/use-ai-queue', () => ({
  useAIQueue: () => ({ data: queue, mutate: mutateQueue }),
  pauseAI: (...a: unknown[]) => pause(...a),
}))
vi.mock('@/features/ai-triage/components/ai-auto-triage-card', () => ({
  AIAutoTriageCard: () => null,
}))
vi.mock('@/features/ai-triage/components/ai-use-cases-section', () => ({
  AIUseCasesSection: () => <p>use-cases-section</p>,
}))
vi.mock('@/features/ai-triage/api/use-ai-autonomy', async (orig) => ({
  ...(await orig<Record<string, unknown>>()),
  useAIAutonomy: () => ({ data: autonomy, isLoading: false, mutate: mutateAutonomy }),
  updateAIAutonomy: (...a: unknown[]) => updateAutonomy(...a),
}))
vi.mock('@/features/assistant/api/use-assistant-settings', async (orig) => ({
  ...(await orig<Record<string, unknown>>()),
  useAssistantSettings: () => ({ data: assistant, mutate: mutateAssistant }),
  saveAssistantSettings: (...a: unknown[]) => saveAssistant(...a),
}))
vi.mock('@/features/ai-triage/components/ai-agents-section', () => ({
  AIAgentsSection: () => null,
}))
vi.mock('@/features/ai-triage/api/use-ai-triage-api', () => ({
  useAIConfig: () => ({
    data: {
      isEnabled: !reason,
      reason,
      platformConfigured,
      provider: 'claude',
      model: 'm',
      monthlyTokenLimit: limit,
      tokensUsedThisMonth: used,
      autoTriageEnabled: false,
    },
    mutate: vi.fn(),
  }),
}))

describe('Settings > AI', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    canEdit = true
    canLimit = false
    queue = { paused: false, may_continue: true }
    settings = { ...base }
    autonomy = limits
    assistant = asking
    reason = 'not_enabled'
    platformConfigured = true
    perms = ['ai_settings:read', 'ai_knowledge:read', 'audit:read', 'ai_triage:trigger']
    limit = 0
    used = 0
    window.history.replaceState(null, '', '/settings/ai')
  })

  it('pauses AI in one press, without a question', async () => {
    canEdit = false
    canLimit = true
    pause.mockResolvedValue({ paused: true, may_continue: false })
    render(<AISettingsPage />)
    await userEvent.click(screen.getByRole('button', { name: 'Pause AI' }))
    expect(screen.queryByRole('alertdialog')).toBeNull()
    expect(pause).toHaveBeenCalledWith(true)
    await waitFor(() => expect(mutateQueue).toHaveBeenCalled())
  })

  it('while paused: names who can resume it, to somebody who cannot', () => {
    canEdit = false
    canLimit = true
    queue = { paused: true, may_continue: false, ask: ['An Example', 'Binh Example'] }
    render(<AISettingsPage />)
    expect(
      screen.getByText('These people can resume it: An Example, Binh Example.')
    ).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Resume AI' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Pause AI' })).toBeNull()
  })

  it('while paused: an administrator resumes it here', async () => {
    queue = { paused: true, may_continue: true }
    pause.mockResolvedValue({ paused: false, may_continue: true })
    render(<AISettingsPage />)
    await userEvent.click(screen.getByRole('button', { name: 'Resume AI' }))
    expect(pause).toHaveBeenCalledWith(false)
  })

  it('who only lowers limits sees the tabs that hold them and asks for nothing else', async () => {
    canEdit = false
    canLimit = true
    perms = ['ai_settings:limit']
    render(<AISettingsPage />)
    expect(screen.getByText(/turn things off and lower limits here/)).toBeInTheDocument()
    expect(screen.queryByRole('tab', { name: 'Provider' })).toBeNull()
    expect(screen.queryByRole('tab', { name: 'Limits and data' })).toBeNull()
    expect(screen.getByRole('tab', { name: 'Use cases' })).toHaveAttribute('aria-selected', 'true')
    expect(readSettings).not.toHaveBeenCalledWith(true)
  })

  it('who only reads changes nothing and cannot pause', () => {
    canEdit = false
    render(<AISettingsPage />)
    expect(screen.getByText(/Only owners and administrators can change/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Pause AI' })).toBeNull()
  })

  it('turns AI triage on only after the consent dialog', async () => {
    update.mockResolvedValue({ ...base, enabled: true, enabled_at: '2026-10-19T00:00:00Z' })
    render(<AISettingsPage />)
    expect(screen.getByText(/no finding content is sent/)).toBeInTheDocument()
    expect(screen.getByText('What is sent')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('switch', { name: /Turn on AI triage/ }))
    expect(update).not.toHaveBeenCalled()
    expect(screen.getByText('Turn on AI triage?')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Turn on' }))
    await waitFor(() => expect(update).toHaveBeenCalledWith({ enabled: true }))
  })

  it('turns it off at once', async () => {
    settings = { ...base, enabled: true, enabled_at: '2026-10-19T00:00:00Z', enabled_by: 'u1' }
    reason = undefined
    update.mockResolvedValue({ ...base, enabled: false })
    render(<AISettingsPage />)
    await userEvent.click(screen.getByRole('switch', { name: /Turn on AI triage/ }))
    await waitFor(() => expect(update).toHaveBeenCalledWith({ enabled: false }))
  })

  it('says when the upgrade kept it on', () => {
    settings = { ...base, enabled: true, enabled_at: '2026-10-19T00:00:00Z', enabled_by: 'upgrade' }
    reason = undefined
    render(<AISettingsPage />)
    expect(screen.getByText(/used AI triage before this setting existed/)).toBeInTheDocument()
  })

  it('is read-only for someone who may not change it', () => {
    canEdit = false
    render(<AISettingsPage />)
    expect(screen.getByRole('switch', { name: /Turn on AI triage/ })).toBeDisabled()
    expect(screen.getByText(/Only owners and administrators/)).toBeInTheDocument()
  })

  describe('says why the AI triage button is missing', () => {
    const title = 'AI triage button is not shown'
    const on = { ...base, enabled: true, enabled_at: '2026-10-19T00:00:00Z' }

    it('names both reasons when AI is off and no provider is set up', () => {
      platformConfigured = false
      render(<AISettingsPage />)
      const notice = screen.getByRole('status', { name: title })
      expect(notice).toHaveTextContent('AI triage is off. Turn it on below.')
      expect(notice).toHaveTextContent('No AI provider is set up.')
      expect(screen.getByRole('button', { name: /Source/ })).toHaveTextContent('Not set up')
      expect(screen.getByRole('button', { name: /Source/ })).not.toHaveTextContent('Platform AI')
    })

    it.each([
      ['platform_not_configured', { ...on }, /No AI provider is set up\./],
      ['own_provider_not_allowed', { ...on, source: 'own' }, /does not allow own providers/],
      ['own_provider_not_configured', { ...on, source: 'own' }, /not set up completely/],
      ['budget_exhausted', { ...on }, /allowance is used up/],
      ['not_enabled', { ...on, source: 'off' }, /AI source is Off/],
    ])('%s', (why, saved, text) => {
      reason = why
      platformConfigured = why !== 'platform_not_configured'
      settings = saved
      render(<AISettingsPage />)
      const notice = screen.getByRole('status', { name: title })
      expect(notice).toHaveTextContent(text)
      expect(notice).not.toHaveTextContent('AI triage is off.')
    })

    it('tells a reader who turns it on', () => {
      canEdit = false
      render(<AISettingsPage />)
      expect(screen.getByRole('status', { name: title })).toHaveTextContent(
        'AI triage is off. An owner or administrator turns it on.'
      )
    })

    it('says so when only the own role is missing it', () => {
      settings = on
      reason = undefined
      perms = ['ai_settings:read']
      render(<AISettingsPage />)
      expect(screen.getByRole('status', { name: title })).toHaveTextContent(
        'Your role does not include starting AI triage.'
      )
    })

    it('is silent when the button is there', () => {
      settings = on
      reason = undefined
      render(<AISettingsPage />)
      expect(screen.queryByText(title)).not.toBeInTheDocument()
      expect(screen.getByRole('button', { name: /Source/ })).toHaveTextContent('Platform AI')
    })
  })

  it('sums the state up in a strip whose tiles open the tab that changes it', async () => {
    limit = 1000
    used = 250
    render(<AISettingsPage />)
    expect(screen.getByText('25%')).toBeInTheDocument()
    expect(screen.queryByText('Use and limits')).not.toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: /This month/ }))
    expect(await screen.findByText('Use and limits')).toBeInTheDocument()
    expect(screen.getByRole('meter')).toHaveAttribute('aria-valuenow', '250')
  })

  it('shows Knowledge and Activity only to those who may read them', () => {
    perms = ['ai_settings:read']
    render(<AISettingsPage />)
    expect(screen.getByRole('tab', { name: 'Provider' })).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Knowledge' })).not.toBeInTheDocument()
    expect(screen.queryByRole('tab', { name: 'Activity' })).not.toBeInTheDocument()
  })

  it.each(['/settings/ai?tab=knowledge', '/settings/ai#ai-knowledge'])(
    'the old address %s leads to the page of knowledge',
    async (address) => {
      window.history.replaceState(null, '', address)
      render(<AISettingsPage />)
      await waitFor(() => expect(router.replace).toHaveBeenCalledWith('/settings/ai/knowledge'))
    }
  )

  it('links to the page of knowledge', () => {
    render(<AISettingsPage />)
    expect(screen.getByRole('link', { name: 'Knowledge' })).toHaveAttribute(
      'href',
      '/settings/ai/knowledge'
    )
  })

  it('has a Use cases tab, opened by its settings search anchor', async () => {
    window.history.replaceState(null, '', '/settings/ai#ai-use-cases')
    render(<AISettingsPage />)
    expect(screen.getByRole('tab', { name: 'Use cases' })).toBeInTheDocument()
    expect(await screen.findByText('use-cases-section')).toBeInTheDocument()
  })

  it('keeps what is sent one click away', async () => {
    render(<AISettingsPage />)
    expect(screen.queryByText(/file path, CVE/)).not.toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'What is sent' }))
    expect(screen.getByText(/file path, CVE/)).toBeInTheDocument()
  })

  it('keeps a typed limit when another tab is opened', async () => {
    window.history.replaceState(null, '', '/settings/ai?tab=use-cases')
    render(<AISettingsPage />)
    const field = await screen.findByLabelText('At most per hour')
    await userEvent.clear(field)
    await userEvent.type(field, '7')
    await userEvent.click(screen.getByRole('tab', { name: 'Provider' }))
    expect(screen.getAllByRole('region', { name: 'Unsaved changes' })).toHaveLength(1)
    await userEvent.click(screen.getByRole('tab', { name: 'Use cases' }))
    expect(screen.getByLabelText('At most per hour')).toHaveValue(7)
  })

  describe('one Save for the source and a limit', () => {
    const bar = () => screen.queryByRole('region', { name: 'Unsaved changes' })
    const save = () => userEvent.click(screen.getByRole('button', { name: /save changes/i }))
    const limit = () => screen.getByLabelText('At most per hour')
    const typeLimit = async (value: string) => {
      await userEvent.click(screen.getByRole('tab', { name: 'Use cases' }))
      await userEvent.clear(limit())
      await userEvent.type(limit(), value)
    }
    /** The page, where a saved value shows only a while after the answer. */
    const open = () => {
      const view = render(<AISettingsPage />)
      const later = (show: (next: never) => void) => async (next: never) => {
        await new Promise((done) => setTimeout(done, 20))
        show(next)
        view.rerender(<AISettingsPage />)
      }
      mutateSettings.mockImplementation(later((next) => (settings = next)))
      mutateAutonomy.mockImplementation(later((next) => (autonomy = next)))
      update.mockImplementation(async (v: object) => ({ ...settings, ...v }))
      updateAutonomy.mockImplementation(async (v: object) => v)
      mutateAssistant.mockImplementation(later((next) => (assistant = next)))
      saveAssistant.mockImplementation(async (v: object) => v)
    }
    const questions = () => screen.getByLabelText('Questions an hour')
    const typeQuestions = async (value: string) => {
      await userEvent.click(screen.getByRole('tab', { name: 'Assistant' }))
      await userEvent.clear(questions())
      await userEvent.type(questions(), value)
    }

    it('stores both, one after the other', async () => {
      open()
      await userEvent.click(screen.getByRole('radio', { name: /^Off/ }))
      await typeLimit('7')
      await save()
      await waitFor(() =>
        expect(updateAutonomy).toHaveBeenCalledWith(expect.objectContaining({ per_hour: 7 }))
      )
      expect(update).toHaveBeenCalledWith({ source: 'off' })
      expect(update.mock.invocationCallOrder[0]).toBeLessThan(
        updateAutonomy.mock.invocationCallOrder[0]!
      )
      await waitFor(() => expect(bar()).toBeNull())
    })

    it('no longer lists what was stored when the next one fails', async () => {
      open()
      updateAutonomy.mockRejectedValue(new Error('no'))
      await userEvent.click(screen.getByRole('radio', { name: /^Off/ }))
      await typeLimit('7')
      await save()
      await waitFor(() => expect(updateAutonomy).toHaveBeenCalled())
      await waitFor(() =>
        expect(screen.getByRole('button', { name: /save changes/i })).toBeEnabled()
      )
      await userEvent.click(screen.getByRole('button', { name: 'What changes' }))
      const listed = screen.getAllByRole('listitem').map((l) => l.textContent)
      expect(listed).toHaveLength(1)
      expect(listed).not.toContain('AI source')
      expect(limit()).toHaveValue(7)
    })

    it('stores the assistant and the tab after it', async () => {
      open()
      await typeQuestions('10')
      await typeLimit('7')
      await userEvent.click(screen.getByRole('button', { name: 'What changes' }))
      expect(screen.getAllByRole('listitem').map((l) => l.textContent)).toContain('Assistant')
      await userEvent.keyboard('{Escape}')
      await save()
      await waitFor(() => expect(bar()).toBeNull())
      expect(saveAssistant).toHaveBeenCalledWith({ ...asking, hourly_limit: 10 })
      expect(updateAutonomy).toHaveBeenCalledWith(expect.objectContaining({ per_hour: 7 }))
    })

    it('keeps what was typed when the assistant is refused, and says so', async () => {
      open()
      saveAssistant.mockRejectedValue(new Error('no'))
      await typeQuestions('10')
      await save()
      await waitFor(() => expect(toast.error).toHaveBeenCalledTimes(1))
      await waitFor(() =>
        expect(screen.getByRole('button', { name: /save changes/i })).toBeEnabled()
      )
      expect(questions()).toHaveValue(10)
      expect(toast.success).not.toHaveBeenCalled()
    })

    it('keeps a changed source when AI triage is turned on or off', async () => {
      const own = {
        ...base,
        enabled: true,
        source: 'own' as const,
        provider: 'openai_compatible' as const,
        base_url: 'https://llm.example.com/v1',
        model: 'm',
      }
      settings = own
      open()
      await userEvent.type(screen.getByLabelText('Model'), '-large')
      await userEvent.click(screen.getByRole('switch', { name: /Turn on AI triage/ }))
      await waitFor(() => expect(settings.enabled).toBe(false))
      expect(update).toHaveBeenCalledWith({ enabled: false })
      await waitFor(() =>
        expect(screen.getByRole('switch', { name: /Turn on AI triage/ })).not.toBeChecked()
      )
      expect(screen.getByLabelText('Model')).toHaveValue('m-large')
      expect(bar()).toBeInTheDocument()
    })

    it('keeps a typed limit when the changes are paused, and does not store it', async () => {
      open()
      await typeLimit('7')
      await userEvent.click(screen.getByRole('button', { name: 'Pause now' }))
      await waitFor(() => expect(autonomy.paused).toBe(true))
      expect(updateAutonomy).toHaveBeenCalledWith({ paused: true, per_hour: 20, per_day: 100 })
      await screen.findByRole('button', { name: 'Resume' })
      expect(limit()).toHaveValue(7)
      expect(bar()).toBeInTheDocument()
      await save()
      await waitFor(() =>
        expect(updateAutonomy).toHaveBeenLastCalledWith({ paused: true, per_hour: 7, per_day: 100 })
      )
      await waitFor(() => expect(bar()).toBeNull())
      expect(limit()).toHaveValue(7)
    })

    it('stores nothing while the source is incomplete, and goes to its field', async () => {
      settings = {
        ...base,
        source: 'own',
        provider: 'openai_compatible',
        base_url: 'https://llm.example.com/v1',
        model: 'm',
      }
      window.history.replaceState(null, '', '/settings/ai?tab=use-cases')
      open()
      await typeLimit('7')
      await userEvent.click(screen.getByRole('tab', { name: 'Provider' }))
      await userEvent.clear(screen.getByLabelText('Model'))
      await userEvent.click(screen.getByRole('tab', { name: 'Use cases' }))
      await save()
      await waitFor(() => expect(screen.getByLabelText('Model')).toHaveFocus())
      expect(screen.getByRole('tab', { name: 'Provider' })).toHaveAttribute('aria-selected', 'true')
      expect(screen.getByText('Choose a model.')).toBeInTheDocument()
      expect(update).not.toHaveBeenCalled()
      expect(updateAutonomy).not.toHaveBeenCalled()
    })
  })
})
