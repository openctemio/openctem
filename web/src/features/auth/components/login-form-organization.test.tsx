import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

vi.mock('next/navigation', async (orig) => ({
  ...(await orig<typeof import('next/navigation')>()),
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), refresh: vi.fn() }),
  useSearchParams: () => params,
}))
vi.mock('../actions/local-auth-actions', () => ({
  loginAction: vi.fn(),
  selectTenantAction: vi.fn(),
  endCurrentSessionAction: vi.fn(),
}))
vi.mock('../actions/social-auth-actions', () => ({ initiateSocialLogin: vi.fn() }))
vi.mock('@/features/sso/actions/sso-auth-actions', () => ({ initiateSSOLogin: vi.fn() }))
vi.mock('../api/use-auth-providers', () => ({
  useAuthProviders: vi.fn(() => ({
    data: { social: { google: true, github: false, microsoft: true } },
  })),
  useEmailUnavailable: vi.fn(() => false),
}))
vi.mock('@/features/sso/api/use-sso-api', () => ({ useTenantSSOProviders: vi.fn() }))
vi.mock('../hooks/use-email-discovery', () => ({ useEmailDiscovery: () => null }))

import { useTenantSSOProviders } from '@/features/sso/api/use-sso-api'
import { LoginForm } from './login-form'

let params = new URLSearchParams()

type Providers = ReturnType<typeof useTenantSSOProviders>
const answer = (data?: { id: string; provider: string; display_name: string }[], error?: unknown) =>
  vi.mocked(useTenantSSOProviders).mockReturnValue({ data, error } as unknown as Providers)

const TYPED = 'Example Holdings sign-in'

beforeEach(() => {
  params = new URLSearchParams('org=example&returnTo=%2Ffindings&error=link_required')
})

describe("LoginForm on an organization's own link", () => {
  it.each([
    ['entra_id', 'Continue with Microsoft'],
    ['google_workspace', 'Continue with Google'],
    ['okta', 'Continue with Okta'],
    ['saml', 'Continue with your organization'],
  ])('names %s by its maker, never by the typed name', (provider, name) => {
    answer([{ id: 'p1', provider, display_name: TYPED }])
    const { container } = render(<LoginForm orgSlug="example" />)
    expect(screen.getByRole('button', { name })).toBeInTheDocument()
    expect(container.innerHTML).not.toContain('Example Holdings')
  })

  it("puts the organization's sign-in first, then the password form", () => {
    answer([{ id: 'p1', provider: 'entra_id', display_name: TYPED }])
    render(<LoginForm orgSlug="example" />)
    const org = screen.getByRole('button', { name: 'Continue with Microsoft' })
    const email = screen.getByLabelText('Email')
    expect(org.compareDocumentPosition(email)).toBe(Node.DOCUMENT_POSITION_FOLLOWING)
    expect(screen.getByText('Or use your email')).toBeInTheDocument()
    // Only this organization's way in: no second Microsoft button beside it.
    expect(screen.queryByRole('button', { name: 'Microsoft' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Google' })).not.toBeInTheDocument()
  })

  it('leads back to the ordinary page and keeps the page to return to', () => {
    answer([{ id: 'p1', provider: 'entra_id', display_name: TYPED }])
    render(<LoginForm orgSlug="example" />)
    expect(screen.getByRole('link', { name: 'Not this organization' })).toHaveAttribute(
      'href',
      '/login?returnTo=%2Ffindings'
    )
  })

  it.each([
    ['no provider', [], undefined],
    ['a failed answer', undefined, new Error('unavailable')],
  ])('is the ordinary page with %s', (_name, data, error) => {
    answer(data, error)
    render(<LoginForm orgSlug="nobody" />)
    expect(screen.queryByText('Or use your email')).not.toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Not this organization' })).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Microsoft' })).toBeInTheDocument()
  })

  it('does not offer to leave while a sensitive action is confirmed', () => {
    answer([{ id: 'p1', provider: 'entra_id', display_name: TYPED }])
    render(<LoginForm orgSlug="example" reauth />)
    expect(screen.queryByRole('link', { name: 'Not this organization' })).not.toBeInTheDocument()
  })
})
