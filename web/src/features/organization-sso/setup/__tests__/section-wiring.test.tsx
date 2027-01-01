import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

import type { OrganizationSSO } from '../../types'

let owner = true
let data: OrganizationSSO

vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', name: 'Example Corp' } }),
}))
vi.mock('@/hooks/use-display-user', () => ({ useDisplayUser: () => ({ name: 'Sam Lee' }) }))
vi.mock('@/lib/permissions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/permissions')>()),
  useCanMutate: () => owner,
  usePermissions: () => ({ isOwner: () => owner, isAtLeast: () => true }),
}))
vi.mock('../../api/use-organization-sso', () => ({
  useOrganizationSSO: () => ({ data, isLoading: false, mutate: vi.fn() }),
  useSSORemoval: () => ({ data: undefined }),
  disconnectSSO: vi.fn(),
}))

import { OrganizationSSOSection } from '../../components/organization-sso-section'

beforeEach(() => {
  owner = true
  data = {
    setup: { allowed: true, reason: null, locked: null },
    sso_required: false,
    connections: [],
    drafts: [],
    return_addresses: { entra_id: '', google_workspace: '' },
  }
})

describe('the section on Settings, Sign-in', () => {
  it('lets an owner set up a connection', () => {
    render(<OrganizationSSOSection />)
    expect(screen.getByRole('button', { name: 'Set up' })).toBeInTheDocument()
  })

  it('lets an administrator prepare one', () => {
    owner = false
    render(<OrganizationSSOSection />)
    expect(screen.getByRole('button', { name: 'Prepare' })).toBeInTheDocument()
  })

  it('offers no setup when the platform administrator sets sign-in', () => {
    data.setup = { allowed: false, reason: 'set_by_platform', locked: null }
    render(<OrganizationSSOSection />)
    expect(screen.queryByRole('button', { name: /^(Set up|Prepare)$/ })).toBeNull()
  })

  it('says to contact the administrator only where no setup is allowed', () => {
    const how = /To add one, contact your platform administrator/
    const { unmount } = render(<OrganizationSSOSection />)
    expect(screen.getByText('No connection yet.')).toBeInTheDocument()
    expect(screen.queryByText(how)).toBeNull()
    unmount()
    data.setup = { allowed: false, reason: 'set_by_platform', locked: null }
    render(<OrganizationSSOSection />)
    expect(screen.getByText(how)).toBeInTheDocument()
  })
})
