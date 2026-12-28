import { renderHook, waitFor } from '@testing-library/react'
import { SWRConfig } from 'swr'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { transformAIConfig } from '@/features/ai-triage/lib/ai-config'
import type { ApiAIConfigResponse } from '@/features/ai-triage/api/ai-triage-api.types'

const KEY = '/api/v1/findings/ai-triage/config'
const get = vi.fn()
let moduleOn = true
let pending = false
vi.mock('@/lib/api/client', () => ({ get: (...a: unknown[]) => get(...a), post: vi.fn() }))
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({
  useModuleEnabled: () => moduleOn,
}))
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => ({ currentTenant: { id: 't1' } }) }))
vi.mock('@/context/permission-provider', () => ({
  usePermissionsSafe: () => ({ hasPermission: () => true }),
}))
vi.mock('@/context/bootstrap-provider', () => ({ useBootstrapPending: () => pending }))

const { useAIUsable } = await import('../use-ai-usable')
const setup = (over: Partial<ApiAIConfigResponse>) =>
  ({ mode: 'platform', is_enabled: false, ...over }) as ApiAIConfigResponse
const usable = () => {
  const cache = new Map()
  return {
    cache,
    ...renderHook(() => useAIUsable(), {
      wrapper: ({ children }: { children: React.ReactNode }) => (
        <SWRConfig value={{ provider: () => cache }}>{children}</SWRConfig>
      ),
    }),
  }
}
const settle = () => new Promise((done) => setTimeout(done, 50))

beforeEach(() => {
  get.mockReset()
  moduleOn = true
  pending = false
})

describe('whether findings can be given to the AI', () => {
  it.each([
    ['set up and on', { is_enabled: true }, true],
    ['never set up', { reason: 'platform_not_configured' }, false],
    ['turned off', { reason: 'not_enabled' }, false],
    // The work waits for the next month by itself, so it may be given.
    ['the month is used up', { reason: 'budget_exhausted' }, true],
  ] as [string, Partial<ApiAIConfigResponse>, boolean][])('%s', async (_, over, want) => {
    get.mockResolvedValue(setup(over))
    const { result } = usable()
    expect(result.current).toBe(false)
    await waitFor(() => expect(get).toHaveBeenCalledOnce())
    await settle()
    expect(result.current).toBe(want)
  })

  it('asks nothing while the page loads its session, and reads the setup from it', async () => {
    pending = true
    get.mockResolvedValue(setup({ is_enabled: true }))
    const { result, rerender, cache } = usable()
    await settle()
    expect(get).not.toHaveBeenCalled()
    // What the session bootstrap writes (context/bootstrap-session.ts).
    cache.set(KEY, { data: transformAIConfig(setup({ is_enabled: true })) })
    pending = false
    rerender()
    await waitFor(() => expect(result.current).toBe(true))
    await settle()
    expect(get).not.toHaveBeenCalled()
  })

  it('is no without the module, and asks nothing', async () => {
    moduleOn = false
    const { result } = usable()
    await settle()
    expect(result.current).toBe(false)
    expect(get).not.toHaveBeenCalled()
  })
})
