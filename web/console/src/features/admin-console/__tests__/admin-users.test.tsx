import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { issuePlatformUserResetLink, runPlatformUserAction } from '../api/use-platform-users'
import { AdminApiError } from '@console/lib/admin-api/client'
import {
  PlatformUserActions as Actions,
  platformUserUnavailableNote,
} from '../components/platform-user-actions'

/** The user page renders both parts: routine near the name, danger at the end. */
function PlatformUserActions(props: Omit<Parameters<typeof Actions>[0], 'part'>) {
  return (
    <>
      <Actions {...props} part="routine" />
      <Actions {...props} part="danger" />
    </>
  )
}
import { PlatformUserBadges, marksThatFit } from '../components/platform-user-badges'
import type { PlatformUserDetail } from '../types'

vi.mock('../api/use-platform-users', async (orig) => ({
  ...(await orig<typeof import('../api/use-platform-users')>()),
  runPlatformUserAction: vi.fn(),
  issuePlatformUserResetLink: vi.fn(),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

function account(patch: Partial<PlatformUserDetail> = {}): PlatformUserDetail {
  return {
    id: 'u1',
    email: 'person@corp.test',
    name: 'Person',
    status: 'active',
    auth_provider: 'local',
    email_verified: true,
    locked: false,
    failed_logins: 0,
    created_at: '2026-10-01T00:00:00Z',
    memberships: 1,
    mfa_enabled: false,
    is_platform_admin: false,
    erased: false,
    blocked: false,
    membership_list: [],
    identities: [],
    sessions: [
      {
        id: 's1',
        auth_method: 'password',
        created_at: '2026-10-08T00:00:00Z',
        last_activity_at: '2026-10-08T01:00:00Z',
        expires_at: '2026-10-09T00:00:00Z',
      },
    ],
    ...patch,
  }
}

const names = () => screen.queryAllByRole('button').map((b) => b.textContent)

describe('PlatformUserActions', () => {
  beforeEach(() => vi.clearAllMocks())

  it('offers only the actions that apply to the account', () => {
    const { rerender } = render(<PlatformUserActions user={account()} onDone={vi.fn()} />)
    expect(names()).toEqual(['Send password reset', 'Sign out everywhere', 'Block account'])
    // The actions that cut the person off sit in the danger zone.
    const zone = screen.getByRole('heading', { name: 'Danger zone' }).closest('section')!
    expect(
      within(zone)
        .getAllByRole('button')
        .map((b) => b.textContent)
    ).toEqual(['Sign out everywhere', 'Block account'])

    rerender(
      <PlatformUserActions
        user={account({
          locked: true,
          failed_logins: 5,
          email_verified: false,
          auth_provider: 'oidc',
          sessions: [],
        })}
        onDone={vi.fn()}
      />
    )
    expect(names()).toEqual(['Unlock', 'Resend verification', 'Block account'])

    // A blocked account is offered the unblock only (no sign-out: its
    // sessions already ended), with the reason shown.
    rerender(
      <PlatformUserActions
        user={account({
          status: 'suspended',
          blocked: true,
          blocked_reason: 'Spam campaign',
          sessions: [],
          auth_provider: 'oidc',
        })}
        onDone={vi.fn()}
      />
    )
    expect(names()).toEqual(['Unblock account'])
    expect(screen.getByText('Blocked: Spam campaign')).toBeInTheDocument()
  })

  it('offers no action for a platform administrator account and says why', () => {
    render(<PlatformUserActions user={account({ is_platform_admin: true })} onDone={vi.fn()} />)
    expect(screen.queryAllByRole('button')).toHaveLength(0)
    const t = (_key: string, fallback?: string) => fallback ?? ''
    expect(
      platformUserUnavailableNote(t as never, { is_platform_admin: true, erased: false })
    ).toMatch(/manage it in Security > Administrators/)
    expect(
      platformUserUnavailableNote(t as never, { is_platform_admin: false, erased: false })
    ).toBe(undefined)
  })

  it('asks for a reason and sends it with the action', async () => {
    const user = userEvent.setup()
    const onDone = vi.fn()
    vi.mocked(runPlatformUserAction).mockResolvedValue({ status: 'sessions_revoked' })
    render(<PlatformUserActions user={account()} onDone={onDone} />)
    await user.click(screen.getByRole('button', { name: 'Sign out everywhere' }))
    expect(screen.queryByLabelText(/code from your authenticator/i)).toBeNull()
    const dialogButtons = screen.getAllByRole('button', { name: 'Sign out everywhere' })
    const confirm = dialogButtons[dialogButtons.length - 1]
    expect(confirm).toBeDisabled()
    await user.type(screen.getByLabelText(/^reason$/i), 'Support case 4411: lost laptop')
    await user.click(confirm)
    await waitFor(() =>
      expect(runPlatformUserAction).toHaveBeenCalledWith(
        'u1',
        'revoke-sessions',
        'Support case 4411: lost laptop'
      )
    )
    await waitFor(() => expect(onDone).toHaveBeenCalled())
  })

  it('shows the refusal from the API', async () => {
    const user = userEvent.setup()
    vi.mocked(runPlatformUserAction).mockRejectedValue(
      new AdminApiError('No email can be sent from this installation; configure SMTP first.', 409)
    )
    render(<PlatformUserActions user={account()} onDone={vi.fn()} />)
    await user.click(screen.getByRole('button', { name: 'Send password reset' }))
    await user.type(screen.getByLabelText(/^reason$/i), 'User asked by phone, ticket 99')
    const buttons = screen.getAllByRole('button', { name: 'Send password reset' })
    await user.click(buttons[buttons.length - 1])
    expect(await screen.findByText(/configure SMTP first/)).toBeInTheDocument()
  })
})

describe('PlatformUserActions block', () => {
  beforeEach(() => vi.clearAllMocks())

  it('blocks with a reason', async () => {
    const user = userEvent.setup()
    vi.mocked(runPlatformUserAction).mockResolvedValue({ status: 'blocked' })
    render(<PlatformUserActions user={account()} onDone={vi.fn()} />)
    await user.click(screen.getByRole('button', { name: 'Block account' }))
    await user.type(screen.getByLabelText(/^reason$/i), 'Abuse report 77: phishing')
    const buttons = screen.getAllByRole('button', { name: 'Block account' })
    await user.click(buttons[buttons.length - 1])
    await waitFor(() =>
      expect(runPlatformUserAction).toHaveBeenCalledWith('u1', 'block', 'Abuse report 77: phishing')
    )
  })
})

describe('PlatformUserBadges', () => {
  it('shows a blocked account as blocked, not by its raw status', () => {
    render(<PlatformUserBadges user={account({ status: 'suspended', blocked: true })} />)
    expect(screen.getByText('Blocked')).toBeInTheDocument()
    expect(screen.queryByText('suspended')).toBeNull()
  })

  it('shows the sign-in state', () => {
    render(
      <PlatformUserBadges
        user={account({ locked: true, email_verified: false, mfa_enabled: true })}
      />
    )
    expect(screen.getByText('Locked')).toBeInTheDocument()
    expect(screen.getByText('Email not verified')).toBeInTheDocument()
    expect(screen.getByText('Two-factor on')).toBeInTheDocument()
  })

  it('in a list row shows the state first and names what does not fit in "+n"', () => {
    render(
      <PlatformUserBadges
        oneLine
        user={account({ locked: true, blocked: true, email_verified: false, mfa_enabled: true })}
      />
    )
    const [phone, desktop] = [...document.querySelectorAll('[data-slot="platform-user-badges"]')]
    // A phone card's chip: the state and how many more.
    expect([...phone.children].map((c) => c.textContent)).toEqual([
      'Blocked',
      '+3Locked, Email not verified, Two-factor on',
    ])
    // A desktop row: the marks that fit, then "+n" naming the others.
    const shown = [...desktop.children].map((c) => c.textContent)
    expect(shown[0]).toBe('Blocked')
    const more = shown[shown.length - 1]!
    expect(more).toMatch(/^\+\d/)
    expect(more).toContain('Two-factor on')
    expect(shown.length).toBeLessThan(5)
  })

  it('keeps a long first mark inside its chip so it never runs over the "+n"', () => {
    render(
      <PlatformUserBadges oneLine user={account({ email_verified: false, mfa_enabled: true })} />
    )
    const [phone] = [...document.querySelectorAll('[data-slot="platform-user-badges"]')]
    const chip = phone.firstElementChild as HTMLElement
    expect(chip.textContent).toBe('Email not verified')
    // The chip clips and its inner row may shrink, so the text ends in an ellipsis.
    expect(chip.className).toContain('overflow-hidden')
    expect(chip.className).toContain('[&>span:first-child]:min-w-0')
  })
})

describe('marksThatFit', () => {
  it('keeps every mark that fits, and room for "+n" when some do not', () => {
    expect(marksThatFit(['Active', 'MFA'])).toBe(2)
    expect(marksThatFit(['Locked', 'Blocked', 'Email not verified', 'MFA'])).toBe(2)
    expect(marksThatFit(['Quản trị viên trang quản trị', 'MFA'])).toBe(1)
  })
})

describe('PlatformUserActions on a server that cannot send email', () => {
  beforeEach(() => vi.clearAllMocks())
  const noEmail = (patch: Partial<PlatformUserDetail> = {}) =>
    account({ email_delivery: false, email_verified: false, mfa_enabled: true, ...patch })

  it('swaps the email actions for the recovery actions, for a super admin only', () => {
    const { rerender } = render(
      <PlatformUserActions user={noEmail()} onDone={vi.fn()} isSuperAdmin />
    )
    expect(names()).toEqual([
      'Copy reset link',
      'Mark email verified',
      'Sign out everywhere',
      'Reset two-factor',
      'Block account',
    ])
    rerender(<PlatformUserActions user={noEmail()} onDone={vi.fn()} />)
    expect(names()).toEqual(['Sign out everywhere', 'Block account'])
  })

  it('shows the reset link once, in its own dialog', async () => {
    const user = userEvent.setup()
    vi.mocked(issuePlatformUserResetLink).mockResolvedValue({
      link: 'https://app.example.test/reset-password#token=tok-9',
      expires_at: '2099-01-01T00:00:00Z',
    })
    render(<PlatformUserActions user={noEmail()} onDone={vi.fn()} isSuperAdmin />)
    await user.click(screen.getByRole('button', { name: 'Copy reset link' }))
    await user.type(screen.getByLabelText(/^reason$/i), 'Support case 5120: lost password')
    const buttons = screen.getAllByRole('button', { name: 'Copy reset link' })
    await user.click(buttons[buttons.length - 1])
    expect(await screen.findByTestId('one-time-link')).toHaveTextContent('#token=tok-9')
    expect(issuePlatformUserResetLink).toHaveBeenCalledWith(
      'u1',
      'Support case 5120: lost password'
    )
    expect(screen.getByText('Shown once')).toBeInTheDocument()
    // The link was not copied, so closing asks first (the link is not shown again).
    await user.click(screen.getByRole('button', { name: 'Done' }))
    expect(await screen.findByText('Close without copying the link?')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Close anyway' }))
    await waitFor(() => expect(screen.queryByTestId('one-time-link')).toBeNull())
  })

  it('sends the two-factor reset through the action route', async () => {
    const user = userEvent.setup()
    vi.mocked(runPlatformUserAction).mockResolvedValue({ status: 'mfa_reset' })
    render(<PlatformUserActions user={noEmail()} onDone={vi.fn()} isSuperAdmin />)
    await user.click(screen.getByRole('button', { name: 'Reset two-factor' }))
    await user.type(screen.getByLabelText(/^reason$/i), 'Owner lost phone and codes, ticket 8')
    const buttons = screen.getAllByRole('button', { name: 'Reset two-factor' })
    await user.click(buttons[buttons.length - 1])
    await waitFor(() =>
      expect(runPlatformUserAction).toHaveBeenCalledWith(
        'u1',
        'mfa/reset',
        'Owner lost phone and codes, ticket 8'
      )
    )
  })
})
