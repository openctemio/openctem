/**
 * Changing roles: giving a member more access (a custom role added) asks first
 * and names what is added; the roles API is called only after confirming. Only
 * what changed is sent, and a second step that fails says what was saved.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { ReactNode } from 'react'
import { I18nProvider } from '@/context/i18n-provider'
import UsersPage from '../page'

const setUserRoles = vi.hoisted(() => vi.fn().mockResolvedValue(undefined))
const updateRole = vi.hoisted(() => vi.fn().mockResolvedValue(undefined))
const reload = vi.hoisted(() => vi.fn())
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }))
vi.mock('sonner', () => ({ toast }))

vi.mock('@/components/layout', () => ({
  Main: ({ children }: { children: ReactNode }) => <main>{children}</main>,
}))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => '/settings/members',
  useSearchParams: () => new URLSearchParams(),
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { slug: 'acme' } }),
}))
vi.mock('@/hooks/use-display-user', () => ({ useDisplayUser: () => ({ id: 'u-self' }) }))
vi.mock('@/lib/permissions', () => ({
  Can: ({ children }: { children: ReactNode }) => <>{children}</>,
  Permission: { MembersInvite: 'members:invite', MembersManage: 'members:manage' },
  usePermissions: () => ({
    // The row menu hides route-gated items by these (an owner passes).
    permissions: ['team:roles:assign', 'team:members:write'],
    can: () => true,
    isLoading: false,
    tenantRole: 'owner',
    isOwner: () => true,
    isAtLeast: () => true,
    canAny: () => permState.canInvite,
  }),
  useCanMutate: () => true,
}))
const permState = vi.hoisted(() => ({ canInvite: true }))
vi.mock('@/features/access-control', () => ({
  useUserRoles: () => ({ roles: [], isLoading: false, mutate: vi.fn() }),
  useRoles: () => ({
    roles: [
      {
        id: 'rc',
        slug: 'auditor',
        name: 'Auditor',
        description: '',
        is_system: false,
        permission_count: 3,
      },
    ],
    isLoading: false,
  }),
  useSetUserRoles: () => ({ setUserRoles, isSetting: false }),
}))
vi.mock('@/features/organization/api/use-tenant-settings', () => ({
  useTenantSettings: () => ({ settings: undefined }),
}))
vi.mock('@/features/organization/api/use-ownership-transfer', () => ({
  usePendingOwnershipTransfer: () => ({ transfer: undefined, mutate: vi.fn() }),
}))
// The page reads the join requests for its tab count (the card's own read, shared).
vi.mock('@/features/organization/api/use-domain-signup', () => ({
  useJoinRequests: () => ({ requests: [] }),
}))
vi.mock('@/features/organization/components/join-requests-card', () => ({
  JoinRequestsCard: () => null,
}))
vi.mock('@/features/organization/components/ownership-transfer-banner', () => ({
  OwnershipTransferBanner: () => null,
}))
vi.mock('@/features/organization/components/transfer-ownership-dialog', () => ({
  TransferOwnershipDialog: () => null,
}))
vi.mock('@/features/organization/components/member-access-dialog', () => ({
  MemberAccessDialog: () => null,
}))
vi.mock('@/features/organization', async (orig) => ({
  ...(await orig<typeof import('@/features/organization')>()),
  useUpdateMemberRole: () => ({ updateRole, isUpdating: false }),
  useMembers: () => ({
    members: [
      {
        id: 'm1',
        user_id: 'u1',
        name: 'Lan Tran',
        email: 'lan@acme.example',
        role: 'member',
        status: 'active',
        joined_at: '2026-10-01T00:00:00Z',
      },
    ],
    total: 1,
    isLoading: false,
    isError: false,
    mutate: reload,
  }),
  useMemberStats: () => ({
    stats: { current: 1, active: 1, suspended: 0, offboarded: 0 },
    mutate: vi.fn(),
  }),
  useInvitations: () => ({ invitations: [], mutate: vi.fn() }),
  useMemberAccessReport: () => ({ report: undefined, isLoading: false }),
  AddUserDialog: () => null,
  InviteUserDialog: () => null,
  SetupLinkDialog: () => null,
  OffboardMemberDialog: () => null,
}))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

globalThis.HTMLElement.prototype.scrollIntoView ??= () => {}
globalThis.HTMLElement.prototype.hasPointerCapture ??= () => false
globalThis.HTMLElement.prototype.releasePointerCapture ??= () => {}

async function openRoles(user: ReturnType<typeof userEvent.setup>) {
  render(
    <I18nProvider locale="en">
      <UsersPage />
    </I18nProvider>
  )
  await user.click(screen.getByRole('button', { name: /Actions for Lan Tran/ }))
  await user.click(await screen.findByRole('menuitem', { name: /Change roles/ }))
  return screen.findByRole('dialog')
}

async function chooseOrgRole(user: ReturnType<typeof userEvent.setup>, name: string) {
  await user.click(screen.getByRole('combobox', { name: 'Role in the organization' }))
  await user.click(await screen.findByRole('option', { name }))
}

beforeEach(() => {
  vi.clearAllMocks()
  setUserRoles.mockResolvedValue(undefined)
  updateRole.mockResolvedValue(undefined)
})

describe('Members page saves only what changed', () => {
  it('sends the role in the organization alone when only it changed', async () => {
    const user = userEvent.setup({ delay: null })
    const dialog = await openRoles(user)
    await chooseOrgRole(user, 'Viewer')
    await user.click(within(dialog).getByRole('button', { name: 'Save changes' }))
    await waitFor(() => expect(updateRole).toHaveBeenCalledWith({ role: 'viewer' }))
    await waitFor(() => expect(toast.success).toHaveBeenCalled())
    expect(setUserRoles).not.toHaveBeenCalled()
  })

  it('says what was saved when the second step fails, and reloads the list', async () => {
    const user = userEvent.setup({ delay: null })
    setUserRoles.mockRejectedValueOnce(new Error('No code was given'))
    const dialog = await openRoles(user)
    await chooseOrgRole(user, 'Viewer')
    await user.click(await within(dialog).findByText('Auditor'))
    await user.click(within(dialog).getByRole('button', { name: 'Save changes' }))
    await user.click(
      within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Give access' })
    )
    const alert = await screen.findByText(/Lan Tran is now Viewer\./)
    expect(alert).toHaveTextContent('The other roles did not change')
    expect(toast.success).not.toHaveBeenCalled()
    expect(reload).toHaveBeenCalled()

    // Saving again sends only what is left.
    updateRole.mockClear()
    await user.click(
      within(screen.getByRole('dialog')).getByRole('button', { name: 'Save changes' })
    )
    await user.click(
      within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Give access' })
    )
    await waitFor(() => expect(setUserRoles).toHaveBeenCalledTimes(2))
    expect(updateRole).not.toHaveBeenCalled()
  })
})

describe('Members page role grant confirmation', () => {
  it('asks before adding a role and saves only after confirming', async () => {
    const user = userEvent.setup({ delay: null })
    render(
      <I18nProvider locale="en">
        <UsersPage />
      </I18nProvider>
    )
    await user.click(screen.getByRole('button', { name: /Actions for Lan Tran/ }))
    await user.click(await screen.findByRole('menuitem', { name: /Change roles/ }))
    const dialog = await screen.findByRole('dialog')
    await user.click(await within(dialog).findByText('Auditor'))
    await user.click(within(dialog).getByRole('button', { name: 'Save changes' }))

    const confirm = await screen.findByRole('alertdialog')
    expect(confirm).toHaveTextContent('Give Lan Tran more access?')
    expect(confirm).toHaveTextContent('Roles added: Auditor.')
    expect(setUserRoles).not.toHaveBeenCalled()
    await user.click(within(confirm).getByRole('button', { name: 'Give access' }))
    await waitFor(() => expect(setUserRoles).toHaveBeenCalledWith({ role_ids: ['rc'] }))
  })
})
