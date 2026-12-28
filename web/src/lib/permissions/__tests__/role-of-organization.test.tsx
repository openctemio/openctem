/**
 * The role a page uses is the one in the organization it shows. The session a
 * tab holds may still be of the organization before the switch.
 */
import { renderHook } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'

const tenant = vi.hoisted(() => ({ current: { id: 'org-b', slug: 'b', role: 'viewer' } }))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: tenant.current }),
}))
vi.mock('@/context/permission-provider', () => ({
  usePermissionsSafe: () => ({ permissions: [], isLoading: false }),
}))

import { usePermissions } from '@/lib/permissions/hooks'
import { useAuthStore } from '@/stores/auth-store'

function session(tenantId: string | undefined, tenantRole: string) {
  useAuthStore.setState({
    status: 'authenticated',
    expiresAt: Date.now() + 900_000,
    user: { id: 'u1', email: 'a@example.com', roles: [], tenantId, tenantRole },
  })
}
const read = () => renderHook(() => usePermissions()).result.current

describe('usePermissions role', () => {
  beforeEach(() => {
    tenant.current = { id: 'org-b', slug: 'b', role: 'viewer' }
  })

  it('an owner of the previous organization is a viewer here', () => {
    session('org-a', 'owner')
    expect(read().tenantRole).toBe('viewer')
    expect(read().isOwner()).toBe(false)
    expect(read().isAdmin()).toBe(false)
    expect(read().tenantId).toBe('org-b')
  })

  it('a session that names no organization does not decide', () => {
    session(undefined, 'owner')
    expect(read().tenantRole).toBe('viewer')
  })

  it('follows a role changed since: the renewed session of this organization wins', () => {
    tenant.current = { id: 'org-b', slug: 'b', role: 'admin' }
    session('org-b', 'viewer')
    expect(read().tenantRole).toBe('viewer')
  })
})
