import { describe, expect, it, vi, beforeEach } from 'vitest'
import { renderHook } from '@testing-library/react'

const state: {
  groups: unknown[]
  roles: { has_full_data_access: boolean }[]
  loading: boolean
  asked: Array<{ hook: string; enabled: boolean | undefined }>
} = { groups: [], roles: [], loading: false, asked: [] }

vi.mock('@/features/access-control/api/use-groups', () => ({
  useMyGroups: (enabled?: boolean) => {
    state.asked.push({ hook: 'groups', enabled })
    return { groups: state.groups, isLoading: state.loading, isError: false }
  },
}))
vi.mock('@/features/access-control/api/use-roles', () => ({
  useMyRoles: (enabled?: boolean) => {
    state.asked.push({ hook: 'roles', enabled })
    return { roles: state.roles, isLoading: false, isError: false }
  },
}))
vi.mock('@/context/i18n-provider', () => ({
  useTranslation: () => ({
    t: (_k: string, fallback: string) => fallback,
  }),
}))

import { useDataReach, useScopedEmptyText } from '../use-scoped-empty'

describe('data reach of an empty list', () => {
  beforeEach(() => {
    state.groups = []
    state.roles = [{ has_full_data_access: false }]
    state.loading = false
    state.asked = []
  })

  it('asks neither the groups nor the roles until the list is known to be empty', () => {
    renderHook(() => useDataReach(false))
    expect(state.asked).toEqual([
      { hook: 'groups', enabled: false },
      { hook: 'roles', enabled: false },
    ])
    state.asked = []
    renderHook(() => useDataReach(true))
    expect(state.asked.every((a) => a.enabled === true)).toBe(true)
  })

  it('a member in no team is told so, with no way to create', () => {
    const reach = renderHook(() => useDataReach()).result.current
    expect(reach).toBe('no_team')
    for (const thing of ['findings', 'imports', 'components'] as const) {
      const text = renderHook(() => useScopedEmptyText(thing, reach)).result.current
      expect(text?.title).toBe('You are not in a team yet')
      expect(text?.description).toMatch(/administrator/i)
      expect(text?.description).not.toMatch(/run a scan|import results|connect a tool/i)
    }
  })

  it('a team member is told about what is shared with them, not that nothing exists', () => {
    state.groups = [{ id: 'g1' }]
    const reach = renderHook(() => useDataReach()).result.current
    expect(reach).toBe('team')
    const text = renderHook(() => useScopedEmptyText('components', reach)).result.current
    expect(text?.title).toBe('No packages on what is shared with you')
  })

  it('the empty exposures list names what is shared, and nothing to a full reach', () => {
    for (const reach of ['no_team', 'team'] as const) {
      const text = renderHook(() => useScopedEmptyText('exposures', reach)).result.current
      expect(text?.title).toBe('No exposures on assets shared with you')
    }
    expect(renderHook(() => useScopedEmptyText('exposures', 'full')).result.current).toBeUndefined()
  })

  it('a full-data role, or an unknown reach, keeps the normal empty state', () => {
    state.roles = [{ has_full_data_access: true }]
    expect(renderHook(() => useDataReach()).result.current).toBe('full')
    expect(renderHook(() => useScopedEmptyText('findings', 'full')).result.current).toBeUndefined()
    state.loading = true
    expect(renderHook(() => useDataReach()).result.current).toBeUndefined()
    expect(
      renderHook(() => useScopedEmptyText('findings', undefined)).result.current
    ).toBeUndefined()
  })
})
