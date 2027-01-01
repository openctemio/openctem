/** The calls go where the server serves them. */

import { describe, expect, it, vi } from 'vitest'

const post = vi.hoisted(() => vi.fn())
vi.mock('@/lib/api/client', () => ({ post, get: vi.fn(), put: vi.fn(), del: vi.fn() }))

import { requestEmailCode } from '../api'

describe('setup calls', () => {
  it('asks for the emailed code under /api/v1/me', async () => {
    await requestEmailCode()
    expect(post).toHaveBeenCalledWith('/api/v1/me/2fa/email-code')
  })
})
