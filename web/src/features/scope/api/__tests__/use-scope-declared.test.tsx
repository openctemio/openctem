import { renderHook, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'
import { SWRConfig } from 'swr'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { useScopeDeclared } from '../use-scope-declared'

const get = vi.fn()
const held = vi.hoisted(() => ({ perms: new Set<string>() }))

vi.mock('@/lib/api/client', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api/client')>()),
  get: (...args: unknown[]) => get(...args),
}))
vi.mock('@/context/tenant-provider', () => ({ useCurrentTenantId: () => 'tenant-1' }))
vi.mock('@/lib/permissions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: (p: string) => held.perms.has(p) }),
}))

import { Permission } from '@/lib/permissions'

const wrapper = ({ children }: { children: ReactNode }) => (
  <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{children}</SWRConfig>
)
const read = () => renderHook(() => useScopeDeclared(), { wrapper })

describe('useScopeDeclared', () => {
  beforeEach(() => {
    get.mockReset()
    held.perms = new Set([Permission.AssetsRead, Permission.ScopeRead])
  })

  it('reads the answer of the attention summary the asset pages already load', async () => {
    get.mockResolvedValue({ scope_declared: false })
    const { result } = read()
    await waitFor(() => expect(result.current).toBe(false))
    expect(get.mock.calls).toEqual([['/api/v1/assets/attention/summary']])
  })

  it('is unknown when the server leaves it out', async () => {
    get.mockResolvedValue({})
    const { result } = read()
    await waitFor(() => expect(get).toHaveBeenCalled())
    expect(result.current).toBeUndefined()
  })

  it('asks nothing for a caller who may not read the scope', () => {
    held.perms = new Set([Permission.AssetsRead])
    expect(read().result.current).toBeUndefined()
    expect(get).not.toHaveBeenCalled()
  })
})
