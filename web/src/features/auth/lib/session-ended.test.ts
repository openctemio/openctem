import { describe, expect, it } from 'vitest'

import { sessionEndedMessage, sessionEndReason } from './session-ended'

describe('session end reasons', () => {
  it('maps refresh refusals to a reason', () => {
    expect(sessionEndReason('REFRESH_TOKEN_REUSED')).toBe('session_reused')
    expect(sessionEndReason('SESSION_EXPIRED')).toBe('session_expired')
    expect(sessionEndReason('REFRESH_TOKEN_EXPIRED')).toBe('session_expired')
    expect(sessionEndReason('NO_REFRESH_TOKEN')).toBe('session_expired')
    expect(sessionEndReason('REFRESH_TOKEN_REVOKED')).toBe('session_revoked')
    expect(sessionEndReason('OWN_SIGN_IN_REQUIRED')).toBe('own_sign_in_required')
    // A suspended organization is said on the sign-in page, never a bare /login.
    expect(sessionEndReason('ORGANIZATION_SUSPENDED')).toBe('organization_suspended')
    expect(sessionEndReason(undefined)).toBeUndefined()
    expect(sessionEndReason('SOMETHING_ELSE')).toBeUndefined()
  })

  it('shows a message only for known reasons', () => {
    expect(sessionEndedMessage('session_reused')?.key).toBe('auth.login.sessionEndedReused')
    expect(sessionEndedMessage('session_expired')?.key).toBe('auth.login.sessionExpired')
    expect(sessionEndedMessage('session_revoked')?.key).toBe('auth.login.sessionEndedRevoked')
    expect(sessionEndedMessage('own_sign_in_required')?.key).toBe(
      'auth.login.sessionEndedOwnSignIn'
    )
    expect(sessionEndedMessage('organization_suspended')?.key).toBe(
      'auth.login.sessionEndedOrgSuspended'
    )
    expect(sessionEndedMessage('<script>')).toBeUndefined()
    expect(sessionEndedMessage(null)).toBeUndefined()
  })
})
