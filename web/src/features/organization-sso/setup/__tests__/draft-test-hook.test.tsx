import { renderHook } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

import type { SignInTestKind } from '@/features/sso/lib/sign-in-test'

import { sendBackDraft, useDraftTest } from '../api'
import type { Draft } from '../types'

const seen = vi.hoisted(() => ({ kinds: [] as unknown[] }))
vi.mock('@/features/sso/lib/sign-in-test', () => ({
  useSignInTest: (kind: unknown) => {
    seen.kinds.push(kind)
    return {}
  },
}))
const client = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn(), del: vi.fn() }))
vi.mock('@/lib/api/client', () => client)

describe('useDraftTest', () => {
  it('reads the result of the draft it started, after the page drew again', async () => {
    client.post.mockResolvedValue({ test_id: 't1', url: 'u', token: 'x' })
    const save = async () => ({ id: 'd1', revision: 3 }) as Draft
    const { rerender } = renderHook(() => useDraftTest(save))
    await (seen.kinds.at(-1) as SignInTestKind<void, unknown>).start()
    rerender()
    await (seen.kinds.at(-1) as SignInTestKind<void, unknown>).read('t1')
    expect(client.get).toHaveBeenCalledWith('/api/v1/organization/settings/sso/draft-tests/t1')
  })
})

describe('sendBackDraft', () => {
  it('rejects the draft as it was reviewed', async () => {
    await sendBackDraft('d1', 3)
    expect(client.post).toHaveBeenCalledWith('/api/v1/organization/settings/sso/drafts/d1/reject', {
      revision: 3,
    })
  })
})
