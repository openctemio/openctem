import { describe, expect, it, vi } from 'vitest'
import { renderHook } from '@testing-library/react'

const keys: Array<string | null> = []
vi.mock('swr', () => ({
  default: (key: string | null) => {
    keys.push(key)
    return { data: undefined, error: undefined, isLoading: false, mutate: vi.fn() }
  },
}))
vi.mock('swr/mutation', () => ({ default: vi.fn() }))
vi.mock('@/lib/api/client', () => ({ fetcher: vi.fn(), fetcherWithOptions: vi.fn() }))

import { useMyRoles } from '../use-roles'

describe('useMyRoles', () => {
  it('fetches nothing while disabled, and /me/roles once enabled', () => {
    keys.length = 0
    const { rerender } = renderHook(({ on }) => useMyRoles(on), { initialProps: { on: false } })
    expect(keys.at(-1)).toBeNull()
    rerender({ on: true })
    expect(keys.at(-1)).toBe('/api/v1/me/roles')
  })
})
