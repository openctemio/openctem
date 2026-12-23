import { act, renderHook, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'
import { SWRConfig } from 'swr'
import { beforeEach, describe, expect, it, vi } from 'vitest'

const get = vi.fn()
const post = vi.fn()
let perms: string[] = []

vi.mock('@/lib/api/client', () => ({
  get: (...a: unknown[]) => get(...a),
  post: (...a: unknown[]) => post(...a),
  patch: vi.fn(),
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', slug: 'acme', role: 'member' } }),
}))
vi.mock('@/context/permission-provider', () => ({
  usePermissionsSafe: () => ({ hasPermission: (p: string) => perms.includes(p) }),
}))

const { judgeTrialItem, useAICheck, useTrial } = await import('../use-ai-checks')

const wrapper = ({ children }: { children: ReactNode }) => (
  <SWRConfig value={{ provider: () => new Map() }}>{children}</SWRConfig>
)

describe('AI check hooks', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    perms = ['ai_triage:read']
  })

  it('ask nothing without ai_triage:read', async () => {
    perms = []
    renderHook(() => useAICheck('c1'), { wrapper })
    await new Promise((r) => setTimeout(r, 30))
    expect(get).not.toHaveBeenCalled()
  })

  it('put the id into the path as one segment', async () => {
    get.mockResolvedValue({ id: 'x', state: 'done' })
    renderHook(() => useAICheck('../../users'), { wrapper })
    await waitFor(() => expect(get).toHaveBeenCalled())
    expect(get.mock.calls[0][0]).toBe('/api/v1/findings/ai-checks/..%2F..%2Fusers')
  })

  it('drop an answer that arrives with a finding nobody has judged yet', async () => {
    // The trial is blind. A server that sends the answer too early must not make the page show it.
    const answer = { verdict: 'real', reasons: [], missing: [] }
    get.mockResolvedValue({
      items: [
        { finding: { id: 'f1' }, judged: false, judgement: null, answer },
        { finding: { id: 'f2' }, judged: true, judgement: 'real', answer },
      ],
    })
    const { result } = renderHook(() => useTrial('c1'), { wrapper })
    await waitFor(() => expect(result.current.data).toBeDefined())
    expect(result.current.data?.items[0].answer).toBeNull()
    expect(result.current.data?.items[1].answer).toEqual(answer)
  })

  it('send only the judgement', async () => {
    post.mockResolvedValue({})
    await act(() => judgeTrialItem('c1', 'f1', 'cannot_tell'))
    expect(post).toHaveBeenCalledWith('/api/v1/findings/ai-checks/c1/trial/f1', {
      judgement: 'cannot_tell',
    })
  })
})
