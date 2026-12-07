import { describe, expect, it, vi } from 'vitest'
import { renderHook, waitFor } from '@testing-library/react'
import { SWRConfig } from 'swr'
import type { ReactNode } from 'react'

vi.mock('@/lib/api/client', () => ({
  get: vi.fn(async () => ({
    data: [
      { id: 'k1', name: 'No scopes', key_prefix: 'oct_a', scopes: null },
      { id: 'k2', name: 'Read', key_prefix: 'oct_b', scopes: ['assets:read'] },
    ],
    total: 2,
  })),
  post: vi.fn(),
  del: vi.fn(),
}))
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => ({ currentTenant: { id: 't' } }) }))

import { useServiceAccountKeys } from '../use-service-accounts'

describe('service account keys with scopes: null', () => {
  it('reads null scopes as an empty list so the row can join them', async () => {
    const wrapper = ({ children }: { children: ReactNode }) => (
      <SWRConfig value={{ provider: () => new Map() }}>{children}</SWRConfig>
    )
    const { result } = renderHook(() => useServiceAccountKeys('sa1'), { wrapper })
    await waitFor(() => expect(result.current.data).toBeDefined())
    const keys = result.current.data?.data ?? []
    expect(keys.map((k) => k.scopes.join(' '))).toEqual(['', 'assets:read'])
  })
})
