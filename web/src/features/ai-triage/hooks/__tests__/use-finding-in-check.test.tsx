import type { ReactNode } from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { renderHook, waitFor } from '@testing-library/react'
import { SWRConfig } from 'swr'

const get = vi.fn()
let perms: string[] = []
let moduleOn = true

vi.mock('@/lib/api/client', () => ({ get: (...a: unknown[]) => get(...a) }))
vi.mock('@/context/tenant-provider', () => ({ useCurrentTenantId: () => 't1' }))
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
    get.mockResolvedValue({ at_it: false, state: 'waiting' })
  })

  it('reads the state for a reader of the finding without ai_triage:read', async () => {
    const { result } = renderHook(() => useFindingInCheck('f1'), { wrapper })
    await waitFor(() => expect(result.current?.state).toBe('waiting'))
    expect(get).toHaveBeenCalledWith('/api/v1/findings/f1/ai-check')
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
