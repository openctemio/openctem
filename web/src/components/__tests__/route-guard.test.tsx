import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'

const state = vi.hoisted(() => ({
  pathname: '/sensors',
  permissions: new Set<string>(),
  moduleIds: ['dashboard'] as string[],
  notEntitled: [] as string[],
  readOnly: {} as Record<string, string>,
  bootstrapped: true,
  permissionsLoading: false,
  replace: vi.fn(),
}))

vi.mock('next/navigation', () => ({
  usePathname: () => state.pathname,
  useRouter: () => ({ back: vi.fn(), push: vi.fn(), replace: state.replace }),
}))
vi.mock('@/lib/permissions/hooks', () => ({
  usePermissions: () => ({
    can: (p: string) => state.permissions.has(p),
    isLoading: state.permissionsLoading,
  }),
}))
vi.mock('@/context/bootstrap-provider', () => ({
  useBootstrapModules: () => ({
    moduleIds: state.moduleIds,
    notEntitledModuleIds: state.notEntitled,
    readOnlyModules: state.readOnly,
    isLoading: false,
  }),
  useBootstrapContextSafe: () => ({ isBootstrapped: state.bootstrapped }),
}))

import { RouteGuard } from '../route-guard'

describe('RouteGuard', () => {
  beforeEach(() => {
    state.pathname = '/sensors'
    state.permissions = new Set()
    state.moduleIds = ['dashboard']
    state.notEntitled = []
    state.readOnly = {}
    state.bootstrapped = true
    state.permissionsLoading = false
    state.replace.mockClear()
  })

  it('sends someone without dashboards from / to My work, not to an access notice', () => {
    state.pathname = '/'
    state.permissions = new Set(['findings:read'])
    state.moduleIds = ['findings']
    render(<RouteGuard>page</RouteGuard>)
    expect(state.replace).toHaveBeenCalledWith('/my-work')
    expect(screen.queryByText('You do not have access to this page')).toBeNull()
  })

  it('keeps / for someone with dashboards', () => {
    state.pathname = '/'
    state.permissions = new Set(['findings:read', 'dashboard:read'])
    state.moduleIds = ['findings']
    render(<RouteGuard>page</RouteGuard>)
    expect(state.replace).not.toHaveBeenCalled()
    expect(screen.getByText('page')).toBeInTheDocument()
  })

  it('renders a module in read-only grace with a banner saying until when', () => {
    state.permissions = new Set(['sensors:read'])
    state.moduleIds = ['sensors']
    state.readOnly = { sensors: '2026-11-08T12:00:00Z' }
    render(<RouteGuard>page</RouteGuard>)
    expect(screen.getByText('page')).toBeInTheDocument()
    const banner = screen.getByRole('status')
    expect(banner).toHaveTextContent(
      `Read-only until ${new Date('2026-11-08T12:00:00Z').toLocaleDateString(undefined, {
        year: 'numeric',
        month: 'short',
        day: 'numeric',
      })}`
    )
    expect(banner).toHaveTextContent(/export/)
  })

  it('opens Who can use AI with AI triage off, and not without the right', () => {
    state.pathname = '/settings/ai/access'
    state.permissions = new Set(['ai:access:manage'])
    const { unmount } = render(<RouteGuard>page</RouteGuard>)
    expect(screen.getByText('page')).toBeInTheDocument()
    unmount()
    state.permissions = new Set(['settings:read', 'team:update'])
    render(<RouteGuard>page</RouteGuard>)
    expect(screen.queryByText('page')).toBeNull()
  })

  it('shows no banner on a module that is not in grace', () => {
    state.permissions = new Set(['sensors:read'])
    state.moduleIds = ['sensors']
    state.readOnly = { pentest: '2026-11-08T12:00:00Z' }
    render(<RouteGuard>page</RouteGuard>)
    expect(screen.queryByRole('status')).toBeNull()
  })

  it('says it is not available for the organization, with no way to turn it on, when denied', () => {
    state.permissions = new Set(['sensors:read', 'team:update'])
    state.notEntitled = ['sensors']
    render(<RouteGuard>page</RouteGuard>)
    expect(screen.getByText('Not available for this organization')).toBeInTheDocument()
    expect(screen.getByText(/administrator of this installation/i)).toBeInTheDocument()
    expect(document.body.textContent).not.toMatch(/\bplan\b/i)
    expect(screen.queryByRole('link', { name: /Manage modules/ })).toBeNull()
  })

  it('says access is denied, not "not available", when the user lacks the permission', () => {
    // The API leaves a module out of the list when the user may not use it, so
    // a member without sensors:read has no "sensors" module either.
    render(<RouteGuard>page</RouteGuard>)
    expect(screen.getByText('You do not have access to this page')).toBeInTheDocument()
    expect(screen.getByText(/You need the permission View sensors\./)).toBeInTheDocument()
    expect(screen.getByText(/Ask an owner or administrator/)).toBeInTheDocument()
    expect(screen.queryByText(/not enabled/)).toBeNull()
    expect(screen.queryByText('page')).toBeNull()
  })

  it('says the feature is switched off when the user holds the permission but the module is off', () => {
    state.permissions = new Set(['sensors:read'])
    render(<RouteGuard>page</RouteGuard>)
    expect(
      screen.getByText('This feature is not enabled for this organization')
    ).toBeInTheDocument()
    expect(screen.queryByText(/plan/i)).toBeNull()
    expect(
      screen.getByText('Ask an administrator of your organization to turn it on.')
    ).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: /Manage modules/ })).toBeNull()
  })

  it('offers an administrator the way to turn the module on', () => {
    state.permissions = new Set(['sensors:read', 'team:update'])
    render(<RouteGuard>page</RouteGuard>)
    expect(screen.getByRole('link', { name: /Manage modules/ })).toBeInTheDocument()
  })

  it('opens the Campaigns page with either campaign read permission', () => {
    state.pathname = '/campaigns'
    state.permissions = new Set(['findings:remediation:read'])
    const { unmount } = render(<RouteGuard>page</RouteGuard>)
    expect(screen.getByText('page')).toBeInTheDocument()
    unmount()
    state.permissions = new Set(['pentest:campaigns:read'])
    render(<RouteGuard>page</RouteGuard>)
    expect(screen.getByText('page')).toBeInTheDocument()
  })

  it('refuses the Campaigns page with neither, and names both as choices', () => {
    state.pathname = '/campaigns'
    state.permissions = new Set(['findings:read'])
    render(<RouteGuard>page</RouteGuard>)
    expect(screen.queryByText('page')).toBeNull()
    expect(screen.getByText('You do not have access to this page')).toBeInTheDocument()
    expect(document.body.textContent).toMatch(/one of/i)
  })

  it('names a settings page by its title and who holds the permission', () => {
    state.pathname = '/settings/audit-log'
    render(<RouteGuard>page</RouteGuard>)
    expect(
      screen.getByText('You do not have access to the "Audit log" settings page')
    ).toBeInTheDocument()
    expect(
      screen.getByText(/View the audit log\. Owners and administrators have it\./)
    ).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /Go to the dashboard/ })).toHaveAttribute('href', '/')
    expect(screen.queryByText(/Required permission/)).toBeNull()
  })

  it('does not render a protected page before the access check can run', () => {
    // Rendering it first let the page fire reads the person may not make.
    state.bootstrapped = false
    render(<RouteGuard>page</RouteGuard>)
    expect(screen.queryByText('page')).toBeNull()
    expect(screen.getByRole('main')).toHaveAttribute('aria-busy', 'true')
  })

  it('waits while the permissions load after the bootstrap, on the first check', () => {
    state.permissionsLoading = true
    state.permissions = new Set(['sensors:read'])
    state.moduleIds = ['sensors']
    render(<RouteGuard>page</RouteGuard>)
    expect(screen.queryByText('page')).toBeNull()
  })

  it('keeps an allowed page mounted while the permissions refresh', () => {
    state.permissions = new Set(['sensors:read'])
    state.moduleIds = ['sensors']
    const { rerender } = render(<RouteGuard>page</RouteGuard>)
    expect(screen.getByText('page')).toBeInTheDocument()
    state.permissionsLoading = true
    rerender(<RouteGuard>page</RouteGuard>)
    expect(screen.getByText('page')).toBeInTheDocument()
  })

  it('renders an unprotected page at once, before the access check', () => {
    state.bootstrapped = false
    state.pathname = '/account'
    render(<RouteGuard>page</RouteGuard>)
    expect(screen.getByText('page')).toBeInTheDocument()
  })

  it('renders the page with both the module and the permission', () => {
    state.permissions = new Set(['sensors:read'])
    state.moduleIds = ['sensors']
    render(<RouteGuard>page</RouteGuard>)
    expect(screen.getByText('page')).toBeInTheDocument()
  })

  it('is the main landmark and the skip link target when access is denied', () => {
    // The denied view replaces the layout's <main id="content">, so without its
    // own landmark the page had none and "Skip to Main" went nowhere.
    render(<RouteGuard>page</RouteGuard>)
    const main = screen.getByRole('main')
    expect(main).toHaveAttribute('id', 'content')
    expect(main).toHaveTextContent('You do not have access to this page')
  })
})
