import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { buildAttention, buildJobAttention, STALE_COMMAND_SECONDS } from '../lib/attention'
import { visibleAdminNav } from '../lib/admin-nav-visibility'
import { AttentionQueue } from '../components/attention-queue'
import type { AdminIdentity, AdminOverview } from '../types'

const mocks = vi.hoisted(() => ({
  admin: { current: null as AdminIdentity | null },
  push: vi.fn(),
}))

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: mocks.push }),
  usePathname: () => '/',
}))
vi.mock('next-themes', () => ({ useTheme: () => ({ setTheme: vi.fn() }) }))
vi.mock('../components/admin-console-shell', () => ({
  useAdmin: () => mocks.admin.current,
}))
vi.mock('@/context/search-provider', () => ({
  useSearch: () => ({ open: true, setOpen: vi.fn() }),
}))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}
Element.prototype.scrollIntoView ??= function () {}

function overview(patch: {
  organizations?: Partial<AdminOverview['organizations']>
  security?: Partial<AdminOverview['security']>
  platform?: Partial<AdminOverview['platform']>
  requests?: AdminOverview['requests']
}): AdminOverview {
  return {
    organizations: { total: 3, without_owner: 0, without_owner_sample: [], ...patch.organizations },
    security: {
      break_glass_sign_ins_7d: 0,
      failed_admin_actions_24h: 0,
      break_glass_tests_overdue: 0,
      ...patch.security,
    },
    platform: {
      schema_version: 1333,
      schema_shipped: 1333,
      schema_dirty: false,
      schema_known: true,
      platform_sensors: { total: 0, online: 0, offline: 0 },
      commands_pending: 0,
      command_oldest_pending_seconds: 0,
      scan_runs_past_deadline: 0,
      outbox_failed: 0,
      outbox_dead: 0,
      ...patch.platform,
    },
    requests: patch.requests,
    generated_at: '2026-10-08T10:00:00Z',
  }
}

describe('buildAttention', () => {
  it('is empty when nothing needs an administrator', () => {
    expect(buildAttention(overview({}), 'super_admin')).toEqual([])
  })

  it('puts critical items first', () => {
    const items = buildAttention(
      overview({
        organizations: { without_owner: 2 },
        platform: { schema_version: 1300 },
        security: { break_glass_sign_ins_7d: 1 },
      }),
      'super_admin'
    )
    expect(items.map((i) => i.id)).toEqual([
      'schema-behind',
      'break-glass-used',
      'orgs-without-owner',
    ])
    expect(items[0].severity).toBe('critical')
  })

  it('a dirty schema wins over a version comparison', () => {
    const items = buildAttention(
      overview({ platform: { schema_dirty: true, schema_version: 1200 } }),
      'readonly'
    )
    expect(items.map((i) => i.id)).toEqual(['schema-dirty'])
  })

  it('does not compare the schema when the shipped version is unknown', () => {
    expect(
      buildAttention(overview({ platform: { schema_shipped: 0, schema_version: 5 } }), 'readonly')
    ).toEqual([])
  })

  it('shows approval requests that wait for this owner', () => {
    const items = buildAttention(
      overview({
        requests: {
          access_pending: 0,
          access_oldest_pending_seconds: 0,
          approvals_waiting: 2,
          approvals_oldest_pending_seconds: 7300,
        },
      }),
      'super_admin'
    )
    expect(items).toHaveLength(1)
    expect(items[0]).toMatchObject({
      id: 'approvals-waiting',
      severity: 'warning',
      vars: { count: 2, hours: 2 },
      href: '/security/approvals',
    })
  })

  it('counts automations that may not ask the AI, and says nothing for none or not known', () => {
    const items = (n?: number | null) =>
      buildAttention(overview({ platform: { ai_automations_owner_refused: n } }), 'readonly')
    expect(items(2)).toMatchObject([
      { id: 'ai-automations-refused', severity: 'warning', vars: { count: 2 } },
    ])
    expect(items(2)[0].href).toBe('/organizations?ai=refused')
    for (const n of [0, null, undefined]) expect(items(n)).toEqual([])
  })

  it('links one organization without an owner straight to it', () => {
    const [item] = buildAttention(
      overview({
        organizations: { without_owner: 1, without_owner_sample: [{ id: 'org-1', name: 'Acme' }] },
      }),
      'ops_admin'
    )
    expect(item.href).toBe('/organizations/org-1?tab=users')
    expect(item.vars?.name).toBe('Acme')
    expect(item.action).toBe('Add an owner')
  })

  it('offers a read-only administrator a view, not an action', () => {
    const [item] = buildAttention(
      overview({
        organizations: { without_owner: 4, without_owner_sample: [{ id: 'o', name: 'X' }] },
      }),
      'readonly'
    )
    expect(item.href).toBe('/organizations?owner=none')
    expect(item.action).toBe('View')
  })

  it('leads everyone to the break-glass test; only a roster manager is told to record it', () => {
    const o = overview({ security: { break_glass_tests_overdue: 1 } })
    expect(buildAttention(o, 'super_admin')[0]).toMatchObject({
      href: '/security/administrators',
      action: 'Record a test',
    })
    expect(buildAttention(o, 'ops_admin')[0]).toMatchObject({
      href: '/security/administrators',
      action: 'Review',
    })
  })

  it('sends waiting access requests to the Requests inbox, late after two days', () => {
    const fresh = buildAttention(
      overview({ requests: { access_pending: 2, access_oldest_pending_seconds: 3600 } }),
      'readonly'
    )
    expect(fresh[0]).toMatchObject({
      id: 'access-requests',
      severity: 'info',
      href: '/requests',
    })
    const late = buildAttention(
      overview({ requests: { access_pending: 1, access_oldest_pending_seconds: 3 * 86400 } }),
      'readonly'
    )
    expect(late[0]).toMatchObject({ severity: 'warning', vars: { count: 1, days: 3 } })
    expect(
      buildAttention(
        overview({ requests: { access_pending: 0, access_oldest_pending_seconds: 0 } }),
        'readonly'
      )
    ).toEqual([])
  })

  it('links refused actions to the filtered activity log', () => {
    const [item] = buildAttention(
      overview({ security: { failed_admin_actions_24h: 3 } }),
      'readonly'
    )
    expect(item.href).toBe('/security/activity?kind=all&outcome=failure')
  })

  it('lists sign-up bursts of the last day', () => {
    const [item] = buildAttention(overview({ security: { signup_bursts_24h: 2 } }), 'readonly')
    expect(item).toMatchObject({
      id: 'signup-bursts',
      severity: 'warning',
      vars: { count: 2 },
      href: '/security/activity?kind=all&action=platform.signup_burst',
    })
  })

  it('lists background jobs that stopped or failed, once', () => {
    const job = (name: string, running: boolean, errors_total: number) => ({
      name,
      running,
      errors_total,
    })
    expect(buildJobAttention([job('a', true, 0)])).toEqual([])
    expect(buildJobAttention(undefined)).toEqual([])
    expect(
      buildJobAttention([job('a', true, 0), job('b', false, 0), job('c', true, 4)])
    ).toMatchObject([{ id: 'jobs-failing', vars: { count: 2 }, href: '/health?tab=jobs' }])
  })

  it('reports platform health problems', () => {
    const ids = buildAttention(
      overview({
        platform: {
          platform_sensors: { total: 4, online: 2, offline: 2 },
          scan_runs_past_deadline: 1,
          outbox_dead: 5,
          commands_pending: 3,
          command_oldest_pending_seconds: STALE_COMMAND_SECONDS + 60,
        },
      }),
      'readonly'
    ).map((i) => i.id)
    expect(ids).toEqual([
      'platform-sensors-offline',
      'scan-runs-past-deadline',
      'outbox-dead',
      'commands-waiting',
    ])
  })
})

describe('AttentionQueue', () => {
  it('says all clear when empty', () => {
    render(<AttentionQueue items={[]} />)
    expect(screen.getByText('All clear')).toBeInTheDocument()
  })

  it('renders each item with its action link and filled-in values', () => {
    const items = buildAttention(
      overview({
        organizations: { without_owner: 1, without_owner_sample: [{ id: 'org-1', name: 'Acme' }] },
        platform: { platform_sensors: { total: 3, online: 1, offline: 2 } },
      }),
      'super_admin'
    )
    render(<AttentionQueue items={items} />)
    const list = screen.getByRole('list', { name: 'Needs attention' })
    expect(within(list).getAllByRole('listitem')).toHaveLength(2)
    expect(screen.getByText(/Acme has no owner/)).toBeInTheDocument()
    expect(screen.getByText('2 of 3 platform sensors are not online.')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /Add an owner/ })).toHaveAttribute(
      'href',
      '/organizations/org-1?tab=users'
    )
  })
})

describe('visibleAdminNav', () => {
  const urls = (role: AdminIdentity['role']) =>
    visibleAdminNav({ id: 'a', email: 'a@x', name: 'A', role }).flatMap((s) =>
      s.items.map((i) => i.url)
    )

  it('hides super-admin pages from other roles', () => {
    expect(urls('readonly')).not.toContain('/security/administrators')
    expect(urls('ops_admin')).not.toContain('/system/admin-sign-in')
    expect(urls('super_admin')).toEqual(
      expect.arrayContaining(['/security/administrators', '/system/admin-sign-in'])
    )
  })

  it('shows what the platform roles grant, elevated or not (RFC-134)', () => {
    const support: AdminIdentity = {
      id: 's',
      email: 's@x',
      name: 'S',
      role: 'readonly',
      roles: ['platform_viewer', 'support'],
      permissions: ['platform.console.read', 'platform.roles.read'],
      max_permissions: [
        'platform.console.read',
        'platform.roles.read',
        'platform.users.read',
        'platform.support.access',
      ],
    }
    const seen = visibleAdminNav(support).flatMap((s) => s.items.map((i) => i.url))
    expect(seen).toEqual(expect.arrayContaining(['/users', '/support', '/security/roles']))
    expect(seen).not.toContain('/security/administrators')
    expect(seen).not.toContain('/system/admin-sign-in')
  })

  it('lists every console page exactly once', () => {
    const all = urls('super_admin')
    expect(new Set(all).size).toBe(all.length)
    expect(all).toContain('/security/activity')
    expect(all).not.toContain('/system-logs')
    expect(all).not.toContain('/administrators')
  })
})

describe('AdminCommandMenu', () => {
  const fetchMock = vi.fn()

  beforeEach(() => {
    vi.clearAllMocks()
    fetchMock.mockReset()
    globalThis.fetch = fetchMock as unknown as typeof fetch
    const page = (data: unknown[]) =>
      new Response(
        JSON.stringify({ data, total: data.length, page: 1, per_page: 8, total_pages: 1 }),
        {
          status: 200,
        }
      )
    fetchMock.mockImplementation(async (url: string) =>
      String(url).includes('/platform-users')
        ? page([{ id: 'user-3', email: 'wile@acme.test' }])
        : page([{ id: 'org-9', name: 'Acme Corp', slug: 'acme' }])
    )
  })

  async function renderMenu(role: AdminIdentity['role']) {
    mocks.admin.current = { id: 'a', email: 'a@x.test', name: 'A', role }
    const { AdminCommandMenu } = await import('../components/admin-command-menu')
    return render(<AdminCommandMenu />)
  }

  it('lists only the pages the role can open', async () => {
    await renderMenu('readonly')
    expect(screen.getByRole('option', { name: /Admin activity/ })).toBeInTheDocument()
    expect(screen.queryByRole('option', { name: /Administrators/ })).not.toBeInTheDocument()
  })

  it('searches organizations on the server and opens the one picked', async () => {
    const user = userEvent.setup()
    await renderMenu('super_admin')
    await user.type(screen.getByRole('combobox'), 'acme')
    const option = await screen.findByRole('option', { name: /Acme Corp/ })
    const urls = fetchMock.mock.calls.map((c) => String(c[0]))
    expect(
      urls.some((u) => u.includes('/api/v1/admin/tenants?') && u.includes('search=acme'))
    ).toBe(true)
    await user.click(option)
    expect(mocks.push).toHaveBeenCalledWith('/organizations/org-9')
  })

  it('finds accounts too and opens the one picked', async () => {
    const user = userEvent.setup()
    await renderMenu('ops_admin')
    await user.type(screen.getByRole('combobox'), 'wile')
    const option = await screen.findByRole('option', { name: /wile@acme.test/ })
    expect(
      fetchMock.mock.calls.some((c) => String(c[0]).includes('/api/v1/admin/platform-users?q=wile'))
    ).toBe(true)
    await user.click(option)
    expect(mocks.push).toHaveBeenCalledWith('/users/user-3')
  })

  it('never searches people for a read-only administrator', async () => {
    const user = userEvent.setup()
    await renderMenu('readonly')
    await user.type(screen.getByRole('combobox'), 'wile')
    await new Promise((r) => setTimeout(r, 400))
    expect(fetchMock.mock.calls.some((c) => String(c[0]).includes('/platform-users'))).toBe(false)
  })

  it('does not query organizations for a one-letter search', async () => {
    const user = userEvent.setup()
    await renderMenu('super_admin')
    await user.type(screen.getByRole('combobox'), 'a')
    await new Promise((r) => setTimeout(r, 300))
    await waitFor(() => expect(fetchMock).not.toHaveBeenCalled())
  })
})
