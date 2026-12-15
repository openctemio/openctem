import { describe, expect, it, vi, beforeEach } from 'vitest'
import { renderHook } from '@testing-library/react'

const state: {
  module: boolean
  perms: Set<string>
  trackers: { total: number } | undefined
  failed: boolean
  keys: Array<string | null>
} = { module: true, perms: new Set<string>(), trackers: { total: 1 }, failed: false, keys: [] }

vi.mock('@/features/integrations/api/use-tenant-modules', () => ({
  useModuleEnabled: () => state.module,
}))
vi.mock('@/context/permission-provider', () => ({
  usePermissions: () => ({ hasPermission: (p: string) => state.perms.has(p) }),
}))

vi.mock('@/context/tenant-provider', () => ({ useCurrentTenantId: () => 'tenant-1' }))
vi.mock('@/lib/api/client', () => ({ get: vi.fn() }))
vi.mock('swr', () => ({
  default: (key: string | null) => {
    state.keys.push(key)
    return {
      data: key ? state.trackers : undefined,
      error: key && state.failed ? new Error('403') : undefined,
    }
  },
}))

import { useCanCreateTicket, useTicketTrackerConnected } from '../use-can-create-ticket'

describe('useCanCreateTicket', () => {
  beforeEach(() => {
    state.module = true
    state.perms = new Set()
    state.trackers = { total: 1 }
    state.failed = false
    state.keys = []
  })
  it('needs findings:write, the gate of POST /findings/{id}/create-ticket', () => {
    expect(renderHook(() => useCanCreateTicket()).result.current).toBe(false)
    state.perms.add('findings:write')
    expect(renderHook(() => useCanCreateTicket()).result.current).toBe(true)
  })
  it('needs the integrations module', () => {
    state.perms.add('findings:write')
    state.module = false
    expect(renderHook(() => useCanCreateTicket()).result.current).toBe(false)
  })
  it('asks the API for nothing: the request budget of a page load holds no tracker check', () => {
    state.perms.add('findings:write')
    renderHook(() => useCanCreateTicket())
    expect(state.keys.filter((k) => k !== null)).toEqual([])
  })
})

describe('useTicketTrackerConnected', () => {
  beforeEach(() => {
    state.trackers = { total: 1 }
    state.failed = false
    state.keys = []
  })
  it('does not fetch until the surface that needs it is open', () => {
    const { result, rerender } = renderHook(({ open }) => useTicketTrackerConnected(open), {
      initialProps: { open: false },
    })
    expect(result.current).toBeUndefined()
    expect(state.keys.every((k) => k === null)).toBe(true)
    rerender({ open: true })
    expect(state.keys.at(-1)).toContain('/api/v1/integrations?category=ticketing')
    expect(result.current).toBe(true)
  })
  it('says none is connected when the list is empty', () => {
    state.trackers = { total: 0 }
    expect(renderHook(() => useTicketTrackerConnected(true)).result.current).toBe(false)
  })
  it('stays unknown while loading, or when integrations are not readable', () => {
    state.trackers = undefined
    expect(renderHook(() => useTicketTrackerConnected(true)).result.current).toBeUndefined()
    state.trackers = { total: 0 }
    state.failed = true
    expect(renderHook(() => useTicketTrackerConnected(true)).result.current).toBeUndefined()
  })
})
