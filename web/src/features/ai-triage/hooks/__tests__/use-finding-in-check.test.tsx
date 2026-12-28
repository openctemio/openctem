import type { ReactNode } from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { renderHook, waitFor } from '@testing-library/react'
import { SWRConfig } from 'swr'

const get = vi.fn()
let perms: string[] = []
let moduleOn = true

vi.mock('@/lib/api/client', () => ({ get: (...a: unknown[]) => get(...a), post: vi.fn() }))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1' } }),
  useCurrentTenantId: () => 't1',
}))
vi.mock('@/context/permission-provider', () => ({
  usePermissionsSafe: () => ({ hasPermission: (p: string) => perms.includes(p) }),
}))
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({
  useModuleEnabled: () => moduleOn,
}))

const { useFindingInCheck } = await import('../use-finding-in-check')

const wrapper = ({ children }: { children: ReactNode }) => (
  <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{children}</SWRConfig>
)

// Study 725: whoever may read the finding sees that the AI is at it.
describe('useFindingInCheck', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    perms = ['findings:read']
    moduleOn = true
    get.mockResolvedValue({ data: null, in_work: { at_it: false, state: 'waiting' } })
  })

  // The page reads the finding's AI triage anyway: no request of its own.
  it('takes the state from the read of the AI triage, for a reader of the finding', async () => {
    const { result } = renderHook(() => useFindingInCheck('f1'), { wrapper })
    await waitFor(() => expect(result.current?.state).toBe('waiting'))
    expect(get.mock.calls.map((c) => c[0])).toEqual(['/api/v1/findings/f1/ai-triage'])
  })

  it('says nothing for a finding that no work has', async () => {
    get.mockResolvedValue({ id: 't', status: 'completed', created_at: '2026-01-01T00:00:00Z' })
    const { result } = renderHook(() => useFindingInCheck('f1'), { wrapper })
    await waitFor(() => expect(get).toHaveBeenCalled())
    expect(result.current).toBeUndefined()
  })

  it.each([
    ['without findings:read', [], true],
    ['without the module', ['findings:read'], false],
  ])('asks nothing %s', (_n, granted, on) => {
    perms = granted
    moduleOn = on
    renderHook(() => useFindingInCheck('f1'), { wrapper })
    expect(get).not.toHaveBeenCalled()
  })
})
