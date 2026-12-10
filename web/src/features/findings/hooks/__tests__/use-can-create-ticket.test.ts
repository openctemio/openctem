import { describe, expect, it, vi, beforeEach } from 'vitest'
import { renderHook } from '@testing-library/react'

const state: {
  module: boolean
  perms: Set<string>
  trackers: { total: number } | undefined
  failed: boolean
} = { module: true, perms: new Set<string>(), trackers: { total: 1 }, failed: false }

vi.mock('@/features/integrations/api/use-tenant-modules', () => ({
  useModuleEnabled: () => state.module,
}))
vi.mock('@/context/permission-provider', () => ({
  usePermissions: () => ({ hasPermission: (p: string) => state.perms.has(p) }),
}))

vi.mock('@/context/tenant-provider', () => ({ useCurrentTenantId: () => 'tenant-1' }))
vi.mock('@/lib/api/client', () => ({ get: vi.fn() }))
vi.mock('swr', () => ({
  default: () => ({ data: state.trackers, error: state.failed ? new Error('403') : undefined }),
}))

import { useCanCreateTicket } from '../use-can-create-ticket'

describe('useCanCreateTicket', () => {
  beforeEach(() => {
    state.module = true
    state.perms = new Set()
    state.trackers = { total: 1 }
    state.failed = false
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
  it('is not offered when no tracker is connected (it could only fail after submit)', () => {
    state.perms.add('findings:write')
    state.trackers = { total: 0 }
    expect(renderHook(() => useCanCreateTicket()).result.current).toBe(false)
  })
  it('stays offered while the trackers are unknown (loading, or integrations not readable)', () => {
    state.perms.add('findings:write')
    state.trackers = undefined
    expect(renderHook(() => useCanCreateTicket()).result.current).toBe(true)
    state.trackers = { total: 0 }
    state.failed = true
    expect(renderHook(() => useCanCreateTicket()).result.current).toBe(true)
  })
})
