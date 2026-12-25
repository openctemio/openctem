import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'

import { FailedSignIns } from '@console/features/admin-console/components/failed-sign-ins'

// server/docs/specs/sign-in-with-the-right-password.md, R14.
describe('FailedSignIns', () => {
  const ago = new Date(Date.now() - 3 * 60 * 1000).toISOString()

  it('shows the count, until when the account is locked, and the last counted failure', () => {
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
    expect(screen.getByText(/locked until/)).toBeInTheDocument()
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
})
