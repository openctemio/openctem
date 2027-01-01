import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { issuePlatformUserSetupCode } from '../api/use-platform-users'
import { PlatformUserActions } from '../components/platform-user-actions'
import type { PlatformUserDetail } from '../types'

vi.mock('../api/use-platform-users', async (orig) => ({
  ...(await orig<typeof import('../api/use-platform-users')>()),
  issuePlatformUserSetupCode: vi.fn(),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const owner = (role = 'owner') =>
  ({
    id: 'u1',
    email: 'person@example.com',
    name: 'Person',
    status: 'active',
    auth_provider: 'oidc',
    email_verified: true,
    locked: false,
    failed_logins: 0,
    mfa_enabled: false,
    is_platform_admin: false,
    erased: false,
    blocked: false,
    membership_list: [{ tenant_id: 't1', tenant_name: 'Example Corp', role, status: 'active' }],
    identities: [],
    sessions: [],
  }) as unknown as PlatformUserDetail

const give = () => screen.queryByRole('button', { name: 'Give a setup code' })

describe('a setup code for an owner', () => {
  beforeEach(() => vi.clearAllMocks())

  it('is offered to a super admin for an owner of an organization only', () => {
    const { rerender } = render(
      <PlatformUserActions user={owner()} onDone={vi.fn()} isSuperAdmin />
    )
    expect(give()).toBeTruthy()
    rerender(<PlatformUserActions user={owner('member')} onDone={vi.fn()} isSuperAdmin />)
    expect(give()).toBeNull()
    rerender(<PlatformUserActions user={owner()} onDone={vi.fn()} />)
    expect(give()).toBeNull()
  })

  it('asks who is being talked to, then shows the code once', async () => {
    vi.mocked(issuePlatformUserSetupCode).mockResolvedValue({
      code: 'ABCD-EFGH',
      expires_at: '2026-12-30T10:00:00Z',
    })
    render(<PlatformUserActions user={owner()} onDone={vi.fn()} isSuperAdmin />)
    await userEvent.click(give()!)
    expect(screen.getByText(/Make sure you are talking to the right person\./)).toBeTruthy()
    expect(issuePlatformUserSetupCode).not.toHaveBeenCalled()

    await userEvent.click(screen.getByRole('button', { name: 'Give a setup code' }))
    expect(issuePlatformUserSetupCode).toHaveBeenCalledWith('u1', 't1')
    expect(await screen.findByText('ABCD-EFGH')).toBeTruthy()

    // Not shown again: closing asks first.
    await userEvent.click(screen.getByRole('button', { name: 'Done' }))
    expect(screen.getByText('Close without copying?')).toBeTruthy()
  })
})
