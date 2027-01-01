/**
 * The console search's actions open their form. An owner who is acting
 * read-only is offered the action (elevation reaches it), so the address it
 * opens must say what it needs instead of doing nothing.
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const elevate = vi.hoisted(() => vi.fn())
const admin = vi.hoisted(() => ({
  role: 'readonly',
  max_role: 'super_admin',
  permissions: [] as string[],
  max_permissions: ['platform.tenants.create', 'platform.sensors.manage'],
}))
vi.mock('../components/admin-console-shell', () => ({
  useAdmin: () => admin,
  useAdminOrNull: () => admin,
}))
vi.mock('../components/elevation-request', () => ({ useRequestElevation: () => elevate }))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn() }),
  usePathname: () => '/organizations',
}))
vi.mock('../api/use-admin-organizations', async (orig) => ({
  ...(await orig<typeof import('../api/use-admin-organizations')>()),
  useOrganizations: () => ({ data: { data: [], total: 0 }, mutate: vi.fn() }),
}))

const { default: OrganizationsPage } = await import('@console/app/(console)/organizations/page')
const { SharedSensorEnroll } = await import('../components/shared-sensor-enroll')

afterEach(() => window.history.replaceState(null, '', '/'))

describe('an action opened from the search while acting read-only', () => {
  it('create organization asks to elevate and can be closed', async () => {
    window.history.replaceState(null, '', '/organizations?new=1')
    const user = userEvent.setup()
    render(<OrganizationsPage />)
    expect(await screen.findByRole('dialog', { name: 'New organization' })).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Elevate' }))
    expect(elevate).toHaveBeenCalled()
    await user.keyboard('{Escape}')
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expect(window.location.search).toBe('')
  })

  it('opens nothing without the address', () => {
    window.history.replaceState(null, '', '/organizations')
    render(<OrganizationsPage />)
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  })

  it('add sensor asks to elevate', async () => {
    window.history.replaceState(null, '', '/sensors?add=1')
    render(<SharedSensorEnroll canEdit={false} onIssue={vi.fn()} />)
    expect(await screen.findByRole('dialog')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Elevate' })).toBeInTheDocument()
  })
})
