import { describe, expect, it } from 'vitest'

import { ApiClientError } from '@/lib/api/error-handler'

import { refusalText } from '../refusals'

const t = ((_key: string, english: string) => english) as Parameters<typeof refusalText>[0]

describe('TEST_NEEDED', () => {
  it('asks the only owner to test with their own account when it is theirs to do', () => {
    const err = new ApiClientError('x', 'TEST_NEEDED', 409, { by: 'you' })
    expect(refusalText(t, err)).toBe(
      'You are the only owner and sign in with this connection. Test it with your own account first.'
    )
  })

  it('keeps the general text otherwise', () => {
    expect(refusalText(t, new ApiClientError('x', 'TEST_NEEDED', 409))).toMatch(/^Test this setup/)
  })
})
