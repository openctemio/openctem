import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { toast } from 'sonner'
import { ApiClientError } from '@/lib/api/error-handler'
import { createFirstTeamAction } from '@/features/auth/actions/local-auth-actions'
import { CreateTeamForm } from '../create-team-form'

// --- Mocks -----------------------------------------------------------------

const mockTrigger = vi.fn()
vi.mock('../../api', () => ({
  useCreateTenant: () => ({ trigger: mockTrigger, isMutating: false }),
}))

const mockApply = vi.fn()
const PRESETS = [
  {
    id: 'asm',
    name: 'Attack Surface Management',
    description: 'External recon',
    target_persona: 'ASM team',
    icon: 'Globe',
    key_outcomes: ['Track external assets'],
    recommended_for: [],
    module_count: 20,
  },
  {
    id: 'vm_essentials',
    name: 'Vulnerability Management',
    description: 'Scan and fix',
    target_persona: 'VM team',
    icon: 'Bug',
    key_outcomes: ['Fix what matters'],
    recommended_for: [],
    module_count: 15,
  },
]
vi.mock('@/features/organization/api/use-tenant-modules', () => ({
  useModulePresetsPublic: () => ({ presets: PRESETS, isLoading: false, isError: false }),
  applyPresetRequest: (...args: unknown[]) => mockApply(...args),
}))

vi.mock('@/features/auth/actions/local-auth-actions', () => ({
  createFirstTeamAction: vi.fn(),
}))

vi.mock('sonner', () => ({
  toast: { success: vi.fn(), error: vi.fn(), warning: vi.fn() },
}))

// jsdom has no real navigation; capture the page loaded instead
// (navigateAfterSessionChange calls assign()).
let originalLocation: Location
beforeEach(() => {
  vi.clearAllMocks()
  originalLocation = window.location
  const fake = {
    href: '',
    assign(url: string) {
      fake.href = url
    },
  }
  Object.defineProperty(window, 'location', { configurable: true, value: fake })
  global.fetch = vi.fn().mockResolvedValue({ ok: true }) as unknown as typeof fetch
})
afterEach(() => {
  Object.defineProperty(window, 'location', { configurable: true, value: originalLocation })
})

async function fillAndSubmit() {
  await userEvent.type(screen.getByLabelText(/organization name/i), 'Acme Corp')
  await waitFor(() =>
    expect(screen.getByRole('button', { name: /create organization/i })).toBeEnabled()
  )
  await userEvent.click(screen.getByRole('button', { name: /create organization/i }))
}

describe('CreateTeamForm — starting set', () => {
  it('shows the optional starting-set picker with the public catalog', () => {
    render(<CreateTeamForm isFirstTeam={false} showCancel={false} />)
    expect(screen.getByText('Starting set')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /attack surface management/i })).toBeInTheDocument()
  })

  // The starting set travels with the create request (the server applies it
  // while the organization is new). A separate apply call afterwards was
  // refused or lost, and the organization silently got every module.
  it('sends the chosen preset with the create request', async () => {
    mockTrigger.mockResolvedValueOnce({ id: 'tenant-123', name: 'Acme Corp' })
    render(<CreateTeamForm isFirstTeam={false} showCancel={false} />)

    await userEvent.click(screen.getByRole('button', { name: /attack surface management/i }))
    await fillAndSubmit()

    await waitFor(() =>
      expect(mockTrigger).toHaveBeenCalledWith(expect.objectContaining({ module_preset_id: 'asm' }))
    )
    expect(mockApply).not.toHaveBeenCalled()
  })

  it('keeps one starting set: picking another replaces the first', async () => {
    mockTrigger.mockResolvedValueOnce({ id: 'tenant-123', name: 'Acme Corp' })
    render(<CreateTeamForm isFirstTeam={false} showCancel={false} />)

    await userEvent.click(screen.getByRole('button', { name: /attack surface management/i }))
    await userEvent.click(screen.getByRole('button', { name: /vulnerability management/i }))
    await fillAndSubmit()

    await waitFor(() => expect(mockTrigger).toHaveBeenCalledTimes(1))
    expect(mockTrigger).toHaveBeenCalledWith(
      expect.objectContaining({ module_preset_id: 'vm_essentials' })
    )
  })

  it('applies nothing when no preset is picked (every module the plan includes)', async () => {
    mockTrigger.mockResolvedValueOnce({ id: 'tenant-123', name: 'Acme Corp' })
    render(<CreateTeamForm isFirstTeam={false} showCancel={false} />)

    await fillAndSubmit()

    await waitFor(() => expect(mockTrigger).toHaveBeenCalled())
    expect(mockTrigger.mock.calls[0][0].module_preset_id).toBeUndefined()
    expect(mockApply).not.toHaveBeenCalled()
  })

  it('completes team creation and opens the new organization', async () => {
    mockTrigger.mockResolvedValueOnce({ id: 'tenant-123', name: 'Acme Corp' })
    render(<CreateTeamForm isFirstTeam={false} showCancel={false} />)

    await userEvent.click(screen.getByRole('button', { name: /attack surface management/i }))
    await fillAndSubmit()

    await waitFor(() => expect(window.location.href).toBe('/'))
    expect(mockApply).not.toHaveBeenCalled()
  })

  it('sends the chosen preset with a first organization too', async () => {
    vi.mocked(createFirstTeamAction).mockResolvedValueOnce({
      success: true,
      tenant: { id: 't-1', slug: 'acme-corp', name: 'Acme Corp', role: 'owner' },
    })
    render(<CreateTeamForm isFirstTeam showCancel={false} />)

    await userEvent.click(screen.getByRole('button', { name: /vulnerability management/i }))
    await fillAndSubmit()

    await waitFor(() =>
      expect(createFirstTeamAction).toHaveBeenCalledWith(
        expect.objectContaining({ modulePresetId: 'vm_essentials' })
      )
    )
    await waitFor(() => expect(window.location.href).toBe('/'))
  })
})

// An owner who must use two-factor authentication stays signed in and sets it
// up in place; never a blank sign-in form right after creating the
// organization.
describe('CreateTeamForm — owner needs two-factor authentication', () => {
  it('continues to the in-place two-factor setup for the new organization', async () => {
    vi.mocked(createFirstTeamAction).mockResolvedValueOnce({
      success: false,
      mfaEnrollmentRequired: true,
      tenant: { id: 't-1', slug: 'acme-corp', name: 'Acme Corp', role: 'owner' },
    })
    render(<CreateTeamForm isFirstTeam showCancel={false} />)

    await fillAndSubmit()

    await waitFor(() => expect(window.location.href).toContain('/two-factor-setup?'))
    const url = new URL(window.location.href, 'http://x')
    expect(url.searchParams.get('org')).toBe('t-1')
    expect(url.searchParams.get('next')).toBe('/')
    expect(window.location.href).not.toContain('/login')
  })
})

// The organization name is the organization's, never derived from the person
// creating it: a "<Name>'s Team" default produced personal organizations.
describe('CreateTeamForm — no personal default name', () => {
  it.each([true, false])('starts with an empty name and slug (first team: %s)', (isFirstTeam) => {
    render(<CreateTeamForm isFirstTeam={isFirstTeam} showCancel={false} />)
    const name = screen.getByLabelText(/organization name/i) as HTMLInputElement
    expect(name.value).toBe('')
    expect(name.placeholder).not.toBe('')
    expect((screen.getByPlaceholderText('acme-corp') as HTMLInputElement).value).toBe('')
    expect(screen.queryByDisplayValue(/'s Team$/)).not.toBeInTheDocument()
  })
})

// A self-hosted console runs on its own domain: the slug prefix states that
// host, not a fixed product domain.
describe('CreateTeamForm — slug prefix', () => {
  it('shows the host the console is served from', () => {
    Object.defineProperty(window, 'location', {
      configurable: true,
      value: { href: '', origin: 'https://ctem.example.com' },
    })
    render(<CreateTeamForm isFirstTeam={false} showCancel={false} />)
    expect(screen.getByTestId('slug-host-prefix')).toHaveTextContent('ctem.example.com/')
    expect(document.body.textContent).not.toContain('openctem.io')
  })
})

// A taken or reserved URL answers 409 ORGANIZATION_URL_NOT_AVAILABLE: the
// slug field says so, whatever the sentence of the answer.
describe('CreateTeamForm — URL not available', () => {
  it('marks the slug field on the 409 code', async () => {
    mockTrigger.mockRejectedValueOnce(
      new ApiClientError('-', 'ORGANIZATION_URL_NOT_AVAILABLE', 409)
    )
    render(<CreateTeamForm isFirstTeam={false} showCancel={false} />)
    await fillAndSubmit()

    expect(await screen.findByText(/this url is not available/i)).toBeInTheDocument()
    expect(toast.error).not.toHaveBeenCalled()
  })
})
