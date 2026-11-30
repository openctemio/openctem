import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import type { AdminIdentity } from '../types'

const mocks = vi.hoisted(() => ({ admin: { current: null as AdminIdentity | null } }))
vi.mock('../components/admin-console-shell', () => ({
  useAdminOrNull: () => mocks.admin.current,
}))
vi.mock('../api/use-platform-roles', () => ({ usePlatformRoles: vi.fn() }))

import { usePlatformRoles } from '../api/use-platform-roles'
import { RoleRequiredNotice } from '../components/role-required-notice'

const viewer = {
  role: 'readonly',
  permissions: ['platform.tenants.read'],
  max_permissions: ['platform.tenants.read'],
} as unknown as AdminIdentity

beforeEach(() => {
  vi.mocked(usePlatformRoles).mockReset()
  mocks.admin.current = viewer
})

describe('RoleRequiredNotice step variant', () => {
  it('names the roles of the catalog that include the permission', () => {
    vi.mocked(usePlatformRoles).mockReturnValue({
      data: {
        roles: [
          {
            key: 'platform_owner',
            name: 'Platform owner',
            permissions: ['platform.tenants.sso.write'],
          },
          { key: 'platform_viewer', name: 'Read-only', permissions: ['platform.tenants.read'] },
        ],
      },
    } as unknown as ReturnType<typeof usePlatformRoles>)
    render(<RoleRequiredNotice permission="platform.tenants.sso.write" variant="step" />)
    expect(screen.getByTestId('step-needs-role')).toHaveTextContent('Needs a Platform owner.')
    expect(usePlatformRoles).toHaveBeenCalledWith(true)
  })

  it('falls back to the Platform owner while the catalog is loading or unresolved', () => {
    vi.mocked(usePlatformRoles).mockReturnValue(
      undefined as unknown as ReturnType<typeof usePlatformRoles>
    )
    render(<RoleRequiredNotice permission="platform.tenants.sso.write" variant="step" />)
    expect(screen.getByTestId('step-needs-role')).toHaveTextContent('Needs a Platform owner.')
  })

  it('the page and inline variants never read the role catalog', () => {
    render(<RoleRequiredNotice permission="platform.tenants.sso.write" variant="page" />)
    render(<RoleRequiredNotice permission="platform.tenants.sso.write" />)
    expect(usePlatformRoles).not.toHaveBeenCalled()
  })
})
