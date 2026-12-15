import { describe, expect, it } from 'vitest'

import { ApiClientError } from '@/lib/api/error-handler'
import { acceptErrorText } from '../ownership-invitations-list'

const t = (_key: string, fallback?: string) => fallback ?? ''

describe('acceptErrorText', () => {
  it('says an invitation to an organization that has an owner is no longer valid, and why', () => {
    const err = new ApiClientError('conflict', 'OWNER_INVITATION_ORGANIZATION_OWNED', 409)
    expect(acceptErrorText(err, t)).toBe(
      'This invitation is no longer valid: the organization already has an owner.'
    )
  })

  it('says a gone invitation is no longer valid instead of a bare "not found"', () => {
    const err = new ApiClientError('invitation not found', 'NOT_FOUND', 404)
    expect(acceptErrorText(err, t)).toBe('This invitation is no longer valid.')
  })

  it('never answers with nothing', () => {
    expect(acceptErrorText(new Error(''), t)).toBe('Could not accept the invitation')
    expect(acceptErrorText(undefined, t)).toBe('Could not accept the invitation')
  })
})
