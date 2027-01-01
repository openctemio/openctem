import { describe, it, expect, vi, beforeEach } from 'vitest'
import { formatDate } from '@/lib/app-locale'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import ScimTokensPage from '@/app/(dashboard)/settings/scim/page'

// ── mocks ──────────────────────────────────────────────────

const mockMutate = vi.fn()
const mockCreate = vi.fn()
const mockRevoke = vi.fn()
const mockRotate = vi.fn()
let listData: { tokens: unknown[]; paused_since?: string } | undefined = { tokens: [] }
let tenantAdmin = true
let tenantOwner = true
let listEnabled: boolean | undefined

vi.mock('@/features/scim-tokens/api/use-scim-tokens', () => ({
  useScimTokens: (opts?: { enabled?: boolean }) => {
    listEnabled = opts?.enabled
    return { data: listData, isLoading: false, mutate: mockMutate }
  },
  useCreateScimToken: () => ({ trigger: mockCreate, isMutating: false }),
  useRevokeScimToken: () => ({ trigger: mockRevoke, isMutating: false }),
  useRotateScimToken: () => ({ trigger: mockRotate, isMutating: false }),
  useScimGroupMappings: () => ({ data: { mappings: {} }, isLoading: false, mutate: vi.fn() }),
  saveScimGroupMappings: vi.fn(),
}))

vi.mock('@/lib/permissions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({
    isAdmin: () => tenantAdmin,
    isOwner: () => tenantOwner,
    isLoading: false,
  }),
}))

vi.mock('sonner', () => ({
  toast: { success: vi.fn(), error: vi.fn() },
}))

vi.mock('@/lib/clipboard', () => ({
  copyToClipboard: vi.fn(async () => true),
}))

describe('ScimTokensPage', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    listData = { tokens: [] }
    tenantAdmin = true
    tenantOwner = true
    listEnabled = undefined
  })

  it('a member or viewer gets no Generate token and no token request', () => {
    // The API refuses /scim-tokens to anyone but an owner or admin; the page
    // used to show them an enabled button next to "Couldn't load".
    tenantAdmin = false
    render(<ScimTokensPage />)
    expect(screen.queryByRole('button', { name: /generate token/i })).toBeNull()
    expect(screen.getByText("Managed by your team's owners and admins")).toBeInTheDocument()
    expect(screen.queryByText('SCIM endpoint')).toBeNull()
    expect(listEnabled).toBe(false)
  })

  it('an administrator who is not the owner sees tokens but cannot generate or revoke', () => {
    // Minting and revoking a SCIM token is owner-only (the API answers 403).
    tenantOwner = false
    listData = {
      tokens: [
        {
          id: 't1',
          name: 'Okta prod',
          prefix: 'oct_scim_ab',
          status: 'active',
          created_at: '2026-06-01T00:00:00Z',
        },
      ],
    }
    render(<ScimTokensPage />)
    expect(listEnabled).toBe(true)
    expect(screen.getByText('Okta prod')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /generate token/i })).toBeDisabled()
    expect(screen.getByRole('button', { name: /revoke okta prod/i })).toBeDisabled()
    expect(screen.getByRole('button', { name: /rotate okta prod/i })).toBeDisabled()
    expect(
      screen.getAllByLabelText(/only the organization owner can generate or revoke scim tokens/i)
        .length
    ).toBeGreaterThan(0)
  })

  it('is available to tenant admins who are not application administrators', () => {
    render(<ScimTokensPage />)
    expect(screen.queryByText('Application administrator only')).not.toBeInTheDocument()
    expect(screen.getByText('Directory sync address')).toBeInTheDocument()
  })

  it('shows the empty state when there are no tokens', () => {
    render(<ScimTokensPage />)
    expect(screen.getByText('No SCIM tokens yet')).toBeInTheDocument()
  })

  it('says that directory sync is paused while sign-in is locked, and keeps the tokens editable', () => {
    listData = { tokens: [], paused_since: '2026-12-28T14:05:00Z' }
    render(<ScimTokensPage />)
    expect(screen.getByText('Directory sync is paused')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /generate token/i })).toBeEnabled()
  })

  it('says nothing about a pause otherwise', () => {
    render(<ScimTokensPage />)
    expect(screen.queryByText('Directory sync is paused')).not.toBeInTheDocument()
  })

  it('renders the SCIM endpoint base URL card', () => {
    render(<ScimTokensPage />)
    expect(screen.getByText('Directory sync address')).toBeInTheDocument()
  })

  it('lists existing tokens with status', () => {
    listData = {
      tokens: [
        {
          id: 't1',
          name: 'Okta prod',
          prefix: 'oct_scim_ab',
          status: 'active',
          created_at: '2026-06-01T00:00:00Z',
        },
      ],
    }
    render(<ScimTokensPage />)
    expect(screen.getByText('Okta prod')).toBeInTheDocument()
    expect(screen.getByText('Active')).toBeInTheDocument()
  })

  it('creates a token and reveals the plaintext once', async () => {
    mockCreate.mockResolvedValueOnce({ token: 'oct_scim_SECRETVALUE', prefix: 'oct_scim_SE' })
    const user = userEvent.setup()
    render(<ScimTokensPage />)

    await user.click(screen.getAllByRole('button', { name: /generate token/i })[0])
    await user.type(screen.getByLabelText('Name'), 'Okta prod')
    await user.click(screen.getByRole('button', { name: /^generate$/i }))

    // Every token has a lifetime: 90 days unless another is picked.
    expect(mockCreate).toHaveBeenCalledWith({ name: 'Okta prod', expires_in_days: 90 })
    // Reveal dialog shows the one-time secret.
    expect(await screen.findByText('oct_scim_SECRETVALUE')).toBeInTheDocument()
    expect(screen.getByText('Copy your SCIM token')).toBeInTheDocument()
    expect(mockMutate).toHaveBeenCalled()
  })

  it('does not create a token when the name is empty', async () => {
    const user = userEvent.setup()
    render(<ScimTokensPage />)

    await user.click(screen.getAllByRole('button', { name: /generate token/i })[0])
    // Submitting with an empty (required) name must not call the create hook.
    await user.click(screen.getByRole('button', { name: /^generate$/i }))

    expect(mockCreate).not.toHaveBeenCalled()
  })

  it('shows an expired token as expired, with its expiry date, and no actions', () => {
    listData = {
      tokens: [
        {
          id: 't1',
          name: 'Okta old',
          prefix: 'oct_scim_ab',
          status: 'expired',
          created_at: '2026-01-01T00:00:00Z',
          expires_at: '2026-04-01T00:00:00Z',
        },
      ],
    }
    render(<ScimTokensPage />)
    expect(screen.getByText('Expired')).toBeInTheDocument()
    expect(screen.getByText(formatDate(new Date('2026-04-01T00:00:00Z')))).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /rotate okta old/i })).toBeNull()
    expect(screen.queryByRole('button', { name: /revoke okta old/i })).toBeNull()
  })

  it('rotates a token and reveals the replacement once', async () => {
    listData = {
      tokens: [
        {
          id: 't1',
          name: 'Okta prod',
          prefix: 'oct_scim_ab',
          status: 'active',
          created_at: '2026-06-01T00:00:00Z',
          expires_at: '2026-12-01T00:00:00Z',
        },
      ],
    }
    mockRotate.mockResolvedValueOnce({ token: 'oct_scim_REPLACEMENT', replaced_id: 't1' })
    const user = userEvent.setup()
    render(<ScimTokensPage />)

    await user.click(screen.getByRole('button', { name: /rotate okta prod/i }))
    const confirm = await screen.findByRole('button', { name: /^rotate token$/i })
    // The token's name must be typed first.
    expect(confirm).toBeDisabled()
    await user.type(screen.getByRole('textbox'), 'Okta prod')
    await user.click(confirm)

    expect(mockRotate).toHaveBeenCalledWith('t1')
    expect(await screen.findByText('oct_scim_REPLACEMENT')).toBeInTheDocument()
    expect(mockMutate).toHaveBeenCalled()
  })
})
