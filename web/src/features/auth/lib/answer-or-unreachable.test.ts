import { describe, expect, it } from 'vitest'

import { answerOrUnreachable } from './answer-or-unreachable'
import { SERVICE_UNAVAILABLE, UNREACHABLE } from './auth-error-codes'

describe('answerOrUnreachable', () => {
  it.each(['Failed to fetch', 'Load failed', 'NetworkError when attempting to fetch resource.'])(
    'turns "%s" into an answer the form can show',
    async (message) => {
      await expect(answerOrUnreachable(Promise.reject(new TypeError(message)))).resolves.toEqual({
        success: false,
        code: UNREACHABLE,
      })
    }
  )

  it("says that the service is not available for a gateway's own answer", async () => {
    const error = new Error('An unexpected response was received from the server.')
    await expect(answerOrUnreachable(Promise.reject(error))).resolves.toEqual({
      success: false,
      code: SERVICE_UNAVAILABLE,
    })
  })

  it('passes an answer and any other error on', async () => {
    await expect(answerOrUnreachable(Promise.resolve({ success: true }))).resolves.toEqual({
      success: true,
    })
    const fault = new Error('Server Action "x" was not found on the server.')
    await expect(answerOrUnreachable(Promise.reject(fault))).rejects.toBe(fault)
  })
})
