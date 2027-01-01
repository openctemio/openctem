import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'

import { FailedSignIns } from '@console/features/admin-console/components/failed-sign-ins'
import { PlatformUserActions } from '@console/features/admin-console/components/platform-user-actions'
import type { PlatformUserDetail } from '@console/features/admin-console/types'

// server/docs/specs/sign-in-with-the-right-password.md, R14.
describe('FailedSignIns', () => {
  const ago = new Date(Date.now() - 3 * 60 * 1000).toISOString()

  it('shows the count, until when new places are refused, and the last counted failure', () => {
    const until = new Date(Date.now() + 10 * 60 * 1000).toISOString()
    render(
      <FailedSignIns
        user={{
          locked: true,
          locked_until: until,
          failed_logins: 5,
          last_failed_login_at: ago,
          last_failed_login_reason: 'wrong_password',
        }}
      />
    )
    expect(screen.getByText('5')).toBeInTheDocument()
    expect(
      screen.getByText(/^New places are refused until .*\d:\d\d.*still work\.$/)
    ).toBeInTheDocument()
    expect(screen.getByTestId('last-failure')).toHaveTextContent(/Last counted failure/)
    expect(screen.getByTestId('last-failure')).toHaveTextContent(/wrong password/)
  })

  it('names a wrong code, and shows no raw value for a reason it does not know', () => {
    const user = { locked: false, failed_logins: 1, last_failed_login_at: ago }
    const { rerender } = render(
      <FailedSignIns user={{ ...user, last_failed_login_reason: 'wrong_code' }} />
    )
    expect(screen.getByTestId('last-failure')).toHaveTextContent(/wrong code/)
    rerender(<FailedSignIns user={{ ...user, last_failed_login_reason: 'something_new' }} />)
    expect(screen.getByTestId('last-failure')).not.toHaveTextContent('something_new')
  })

  it('has no line without a failure on record', () => {
    render(<FailedSignIns user={{ locked: false, failed_logins: 0 }} />)
    expect(screen.queryByTestId('last-failure')).toBeNull()
  })

  it('shows places on hold and until when, also when the account is not locked', () => {
    const until = new Date(Date.now() + 10 * 60 * 1000).toISOString()
    const user = { locked: false, failed_logins: 0, paused_places: 2, paused_until: until }
    const { rerender } = render(<FailedSignIns user={user} />)
    expect(screen.getByTestId('paused-places')).toHaveTextContent(/Places on hold: 2, until/)
    rerender(<FailedSignIns user={{ ...user, paused_places: 0, paused_until: undefined }} />)
    expect(screen.queryByTestId('paused-places')).toBeNull()
  })
})

describe('Unlock', () => {
  const user = {
    id: 'u1',
    email: 'person@example.com',
    auth_provider: 'local',
    status: 'active',
    locked: false,
    blocked: false,
    failed_logins: 0,
    sessions: [],
    email_verified: true,
    email_delivery: true,
  } as unknown as PlatformUserDetail

  it('is offered when only a place is on hold', () => {
    const { rerender } = render(<PlatformUserActions user={user} onDone={() => {}} />)
    expect(screen.queryByRole('button', { name: 'Unlock' })).toBeNull()
    rerender(<PlatformUserActions user={{ ...user, paused_places: 1 }} onDone={() => {}} />)
    expect(screen.getByRole('button', { name: 'Unlock' })).toBeInTheDocument()
  })
})
