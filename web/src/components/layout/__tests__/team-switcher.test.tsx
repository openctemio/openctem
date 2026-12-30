import { describe, expect, it, vi, beforeEach } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SidebarProvider } from '@/components/ui/sidebar'
import { holdUnsaved } from '@/lib/unsaved-input'

// Radix Popover measures its content; jsdom has no ResizeObserver.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const push = vi.fn()
vi.mock('next/navigation', () => ({ useRouter: () => ({ push }) }))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

type Org = {
  id: string
  name: string
  slug: string
  role?: string
  organization_suspended?: boolean
}
const tenantState = {
  currentTenant: {
    id: '7f3c2a1e-0000-4000-8000-000000000001',
    name: 'ORG tenant',
    slug: 'org-tenant',
    role: 'owner',
  } as { id: string; name: string; slug: string; role: string } | null,
  tenants: [] as Org[],
  isLoading: false,
  isSwitching: false,
  switchTeam: vi.fn(async () => {}),
  error: null,
  loadTenants: vi.fn(),
}
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => tenantState }))
vi.mock('@/context/bootstrap-provider', () => ({
  useBootstrapContextSafe: () => ({ isBootstrapped: true }),
}))
let canCreate = false
vi.mock('@/features/auth/hooks/use-can-create-organization', () => ({
  useCanCreateOrganization: () => ({ canCreate }),
}))

// Settings items the user may open (permission-filtered in the real hook).
let visibleSettings: Array<{ id: string; label: string; url: string }> = []
vi.mock('@/hooks/use-settings-nav', () => ({
  useSettingsNav: () => [{ id: 'g', items: visibleSettings }],
}))

const memberStats = vi.fn()
let totalMembers: number | undefined = 12
vi.mock('@/features/organization/api/use-members', () => ({
  useMemberStats: (id: string | undefined) => {
    memberStats(id)
    return {
      stats: id && totalMembers !== undefined ? { total_members: totalMembers } : undefined,
      isLoading: false,
    }
  },
}))

vi.mock('@/hooks/use-display-user', () => ({
  useDisplayUser: () => ({ id: 'u1', name: 'Jane', email: 'jane@example.com' }),
}))

const leaveFor = vi.hoisted(() => vi.fn())
vi.mock('@/lib/session-navigation', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/session-navigation')>()),
  navigateAfterSessionChange: leaveFor,
}))

const copy = vi.fn(async (_value: string) => true)
vi.mock('@/lib/clipboard', () => ({ copyToClipboard: (v: string) => copy(v) }))

import { TeamSwitcher } from '../team-switcher'
import { SIDEBAR_TRAILING_SLOT_CLASS } from '../sidebar-brand'

const ORG_ID = '7f3c2a1e-0000-4000-8000-000000000001'

function renderSwitcher() {
  return render(
    <SidebarProvider>
      <TeamSwitcher />
    </SidebarProvider>
  )
}

const org = (id: string, name: string, role = 'member'): Org => ({ id, name, slug: id, role })

async function openCard() {
  const user = userEvent.setup()
  await user.click(screen.getByTestId('team-switcher-trigger'))
  return { user, card: await screen.findByTestId('org-card') }
}

describe('TeamSwitcher', () => {
  beforeEach(() => {
    canCreate = false
    totalMembers = 12
    tenantState.isSwitching = false
    tenantState.tenants = [org(ORG_ID, 'ORG tenant', 'owner')]
    tenantState.switchTeam.mockClear()
    tenantState.loadTenants.mockClear()
    memberStats.mockClear()
    copy.mockClear()
    push.mockClear()
    visibleSettings = [
      { id: 'members', label: 'Members', url: '/settings/members' },
      { id: 'api-keys', label: 'API keys', url: '/settings/api-keys' },
    ]
  })

  it('loads the organization list once the app is ready', () => {
    renderSwitcher()
    expect(tenantState.loadTenants).toHaveBeenCalled()
  })

  it('names the organization on the trigger, with no plan or tier badge', () => {
    renderSwitcher()
    const trigger = screen.getByTestId('team-switcher-trigger')
    expect(trigger).toHaveTextContent('ORG tenant')
    expect(trigger).not.toHaveTextContent(/free|pro|enterprise|plan/i)
  })

  it('keeps the initials chip out of the accessible name', () => {
    // The name must contain the visible label (WCAG 2.5.3); the initials only
    // repeat the organization name.
    renderSwitcher()
    const trigger = screen.getByTestId('team-switcher-trigger')
    const chip = trigger.firstElementChild as HTMLElement
    expect(chip.getAttribute('aria-hidden')).toBe('true')
    expect(trigger.getAttribute('aria-label')).toContain('ORG tenant')
  })

  it('opens the card with a single organization, and its chevron says the row opens it', async () => {
    renderSwitcher()
    expect(screen.getByTestId('team-switcher-chevron')).toBeInTheDocument()
    const { card } = await openCard()
    expect(within(card).getByText('ORG tenant')).toBeInTheDocument()
    expect(within(card).queryByTestId('org-card-plan')).toBeNull()
    expect(card).not.toHaveTextContent(/\bplan\b|enterprise/i)
  })

  it('puts the chevron in the same trailing slot as the collapse button', () => {
    renderSwitcher()
    const slot = screen.getByTestId('team-switcher-chevron-slot')
    for (const c of SIDEBAR_TRAILING_SLOT_CLASS.split(' ')) expect(slot.className).toContain(c)
    expect(slot.className).toContain('-me-1.5')
    expect(slot).toContainElement(screen.getByTestId('team-switcher-chevron'))
  })

  it('shows the role, the member count linking to members, and the signed-in email', async () => {
    renderSwitcher()
    const { card } = await openCard()
    expect(within(card).getByText('Your role')).toBeInTheDocument()
    expect(within(card).getByText('Owner')).toBeInTheDocument()
    const members = within(card).getByTestId('org-card-members')
    expect(members).toHaveTextContent('12 members')
    expect(members).toHaveAttribute('href', '/settings/members')
    expect(within(card).getByTestId('org-card-email')).toHaveTextContent('jane@example.com')
    expect(card).toHaveTextContent('Signed in as jane@example.com')
  })

  it('says "1 member", not "1 members"', async () => {
    totalMembers = 1
    renderSwitcher()
    const { card } = await openCard()
    expect(within(card).getByTestId('org-card-members')).toHaveTextContent(/^1 member$/)
  })

  it('reads the member count only once the card is open', async () => {
    renderSwitcher()
    expect(memberStats).not.toHaveBeenCalledWith(ORG_ID)
    await openCard()
    expect(memberStats).toHaveBeenCalledWith(ORG_ID)
  })

  it('leaves out members and API keys when the user may not open them', async () => {
    visibleSettings = []
    renderSwitcher()
    const { card } = await openCard()
    expect(within(card).queryByTestId('org-card-members')).toBeNull()
    expect(within(card).queryByTestId('org-card-api-keys')).toBeNull()
    expect(memberStats).not.toHaveBeenCalledWith(ORG_ID)
  })

  it('links to the API keys page and never shows a key', async () => {
    renderSwitcher()
    const { card } = await openCard()
    expect(within(card).getByTestId('org-card-api-keys')).toHaveAttribute(
      'href',
      '/settings/api-keys'
    )
    expect(card.textContent).not.toMatch(/oct_/)
    expect(document.body.textContent).not.toMatch(/oct_[A-Za-z0-9]/)
  })

  it('shows the organization ID and copies it', async () => {
    renderSwitcher()
    const { user, card } = await openCard()
    expect(within(card).getByTestId('org-card-id')).toHaveTextContent(ORG_ID)
    await user.click(within(card).getByRole('button', { name: 'Copy organization ID' }))
    expect(copy).toHaveBeenCalledWith(ORG_ID)
    expect(await within(card).findByRole('status')).toHaveTextContent('Copied')
  })

  it('hides "Create organization" when creation is not allowed', async () => {
    renderSwitcher()
    const { card } = await openCard()
    expect(within(card).queryByText('Create organization')).toBeNull()
    expect(within(card).queryByText(/add team/i)).toBeNull()
  })

  it('offers "Create organization" and a chevron when creation is allowed', async () => {
    canCreate = true
    renderSwitcher()
    expect(screen.getByTestId('team-switcher-chevron')).toBeInTheDocument()
    const { user, card } = await openCard()
    await user.click(within(card).getByRole('button', { name: 'Create organization' }))
    expect(push).toHaveBeenCalledWith('/settings/tenant/create')
  })

  it('lists organizations to switch to only with more than one', async () => {
    renderSwitcher()
    const { card } = await openCard()
    expect(within(card).queryByText('Switch organization')).toBeNull()
    expect(within(card).queryAllByTestId('org-card-switch-item')).toHaveLength(0)
  })

  it('switches with the existing switch logic, marking the current one', async () => {
    tenantState.tenants = [org(ORG_ID, 'ORG tenant', 'owner'), org('t2', 'Second org', 'viewer')]
    renderSwitcher()
    expect(screen.getByTestId('team-switcher-chevron')).toBeInTheDocument()
    const { user, card } = await openCard()
    expect(within(card).getByText('Switch organization')).toBeInTheDocument()
    const items = within(card).getAllByTestId('org-card-switch-item')
    expect(items).toHaveLength(2)
    expect(items[0]).toHaveAttribute('aria-current', 'true')
    expect(items[1]).toHaveTextContent('Viewer')

    // Keyboard: arrow down from the first moves to the second.
    items[0].focus()
    await user.keyboard('{ArrowDown}')
    expect(items[1]).toHaveFocus()
    await user.keyboard('{Enter}')
    expect(tenantState.switchTeam).toHaveBeenCalledWith('t2')
  })

  it('leads to the set-up page of an organization that asks for two-factor', async () => {
    tenantState.tenants = [org(ORG_ID, 'ORG tenant', 'owner'), org('t2', 'Second org')]
    tenantState.switchTeam.mockRejectedValueOnce(
      Object.assign(new Error('refused'), { code: 'MFA_ENROLLMENT_REQUIRED' })
    )
    renderSwitcher()
    const { user, card } = await openCard()
    await user.click(within(card).getAllByTestId('org-card-switch-item')[1])
    expect(leaveFor).toHaveBeenCalledWith('/two-factor-setup?next=%2F&org=t2')
  })

  it('stays on the page when a switch fails for another reason', async () => {
    leaveFor.mockClear()
    tenantState.tenants = [org(ORG_ID, 'ORG tenant', 'owner'), org('t2', 'Second org')]
    tenantState.switchTeam.mockRejectedValueOnce(
      Object.assign(new Error('refused'), { code: 'SSO_REQUIRED' })
    )
    renderSwitcher()
    const { user, card } = await openCard()
    await user.click(within(card).getAllByTestId('org-card-switch-item')[1])
    expect(leaveFor).not.toHaveBeenCalled()
  })

  it('asks first when the page has unsaved changes', async () => {
    tenantState.tenants = [org(ORG_ID, 'ORG tenant', 'owner'), org('t2', 'Second org')]
    const release = holdUnsaved()
    renderSwitcher()
    const user = userEvent.setup()
    await user.keyboard('{Control>}{Shift>}2{/Shift}{/Control}')
    expect(await screen.findByText('Leave without saving?')).toBeInTheDocument()
    expect(tenantState.switchTeam).not.toHaveBeenCalled()
    await user.click(screen.getByRole('button', { name: 'Leave and discard' }))
    expect(tenantState.switchTeam).toHaveBeenCalledWith('t2')
    release()
  })

  it('does not switch when the current organization is clicked', async () => {
    tenantState.tenants = [org(ORG_ID, 'ORG tenant', 'owner'), org('t2', 'Second org')]
    renderSwitcher()
    const { user, card } = await openCard()
    await user.click(within(card).getAllByTestId('org-card-switch-item')[0])
    expect(tenantState.switchTeam).not.toHaveBeenCalled()
  })

  // UX-394: the same list as the sign-in picker.
  it('lists a suspended organization last, marked, and does not offer it', async () => {
    tenantState.tenants = [
      { ...org('t-susp', 'Paused org'), organization_suspended: true },
      org(ORG_ID, 'ORG tenant', 'owner'),
      org('t2', 'Second org'),
    ]
    renderSwitcher()
    const { user, card } = await openCard()
    const items = within(card).getAllByTestId('org-card-switch-item')
    expect(items.map((i) => i.textContent)).toEqual([
      expect.stringContaining('ORG tenant'),
      expect.stringContaining('Second org'),
      expect.stringContaining('Paused org'),
    ])
    const paused = items[2]
    expect(paused).toHaveTextContent(
      'Suspended. Ask one of its owners; if you own it, contact support.'
    )
    expect(paused).toBeDisabled()
    expect(paused).toHaveAttribute('data-suspended', 'true')
    await user.click(paused)
    // The shortcut skips it too (third position).
    await user.keyboard('{Control>}{Shift>}3{/Shift}{/Control}')
    expect(tenantState.switchTeam).not.toHaveBeenCalled()
  })
})
