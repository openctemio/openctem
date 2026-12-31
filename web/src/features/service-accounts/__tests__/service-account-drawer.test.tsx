/**
 * The drawer of a service account (research 852, R1 to R6): its roles and teams
 * are given and taken there, on the routes that do it for anybody. Only the
 * network and the signed-in person's rights are replaced.
 */

import { useEffect, type ReactNode } from 'react'
import { SWRConfig, useSWRConfig } from 'swr'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import ServiceAccountsPage from '@/app/(dashboard)/settings/service-accounts/page'
import { ApiClientError } from '@/lib/api/error-handler'
import { bindEpochMutate } from '@/lib/swr-mutate'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

const VIEWER = '00000000-0000-0000-0000-000000000004'
const FIXER = '00000000-0000-0000-0000-000000000011'
const sys = (n: string, slug: string, name: string, extra = {}) => ({
  id: `00000000-0000-0000-0000-0000000000${n}`,
  slug,
  name,
  description: `${name} role`,
  is_system: true,
  has_full_data_access: false,
  permissions: ['findings:read'],
  ...extra,
})
const custom = (id: string, name: string, extra = {}) => ({
  id,
  slug: id,
  name,
  description: '',
  is_system: false,
  has_full_data_access: false,
  permissions: ['findings:read'],
  ...extra,
})
const ROLES = [
  sys('01', 'owner', 'Owner', { has_full_data_access: true }),
  sys('02', 'admin', 'Administrator', { has_full_data_access: true }),
  sys('03', 'member', 'Member'),
  sys('04', 'viewer', 'Viewer'),
  sys('11', 'fixer', 'Fixer'),
  sys('12', 'fix_lead', 'Fix lead'),
  custom('weekly', 'Weekly scan'),
  custom('all', 'Sees everything', { has_full_data_access: true }),
  custom('more', 'Has more', { permissions: ['findings:read', 'integrations:manage'] }),
]
const team = (id: string, name: string, assets: number, scope = 'specific') => ({
  id,
  name,
  asset_count: assets,
  access: { presets: [], scope_mode: scope, privileged: false, other_roles: 0 },
})
const TEAMS = [
  team('core', 'Core systems', 214),
  team('pay', 'Payments', 36),
  team('soc', 'Everything', 9000, 'all_assets'),
]

const ALL = [
  'team:members:read',
  'team:roles:read',
  'team:roles:assign',
  'team:groups:read',
  'team:groups:members',
  'service_accounts:manage',
  'integrations:api_keys:read',
  'integrations:api_keys:write',
  'integrations:api_keys:delete',
  'findings:read',
]
let rights: string[] = ALL
let role = 'admin'
let account: Record<string, unknown>
let reach: number
let listFails = false
let refuse: Error | undefined

const calls: string[] = []
const answer = async (url: string) => {
  calls.push(`GET ${url}`)
  const path = url.split('?')[0]
  if (path === '/api/v1/service-accounts') {
    if (listFails) throw new ApiClientError('boom', 'INTERNAL', 500)
    return { data: [{ ...account }] }
  }
  if (path.endsWith('/reach')) return { visible_assets: reach }
  if (path.endsWith('/api-keys')) {
    return {
      data: [{ id: 'k1', name: 'connector', key_prefix: 'oct_ab', scopes: ['findings:read'] }],
      total: 1,
    }
  }
  if (path === '/api/v1/roles') return { roles: ROLES, total: ROLES.length }
  if (path === '/api/v1/groups') {
    const q = new URLSearchParams(url.split('?')[1]).get('search')?.toLowerCase() ?? ''
    const groups = TEAMS.filter((g) => g.name.toLowerCase().includes(q))
    return { groups, total_count: groups.length }
  }
  return {}
}
const change = async (what: string) => {
  calls.push(what)
  if (refuse) throw refuse
  const give = /^POST \/api\/v1\/users\/sa1\/roles (.*)$/.exec(what)
  const join = /^POST \/api\/v1\/groups\/(\w+)\/members/.exec(what)
  const take = /^DELETE \/api\/v1\/users\/sa1\/roles\/(.+)$/.exec(what)
  const leave = /^DELETE \/api\/v1\/groups\/(\w+)\/members\/sa1$/.exec(what)
  const list = (k: string) => (account[k] as { id: string; name: string }[]) ?? []
  if (give) {
    const r = ROLES.find((x) => x.id === JSON.parse(give[1]).role_id)!
    account.roles = [...list('roles'), { id: r.id, name: r.name }]
  }
  if (join) {
    const g = TEAMS.find((x) => x.id === join[1])!
    account.teams = [...list('teams'), { id: g.id, name: g.name }]
    reach += g.asset_count
  }
  if (take) account.roles = list('roles').filter((r) => r.id !== take[1])
  if (leave) {
    account.teams = list('teams').filter((g) => g.id !== leave[1])
    reach = 0
  }
}

vi.mock('@/lib/api/client', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api/client')>()),
  get: (url: string) => answer(url),
  fetcher: (url: string) => answer(url),
  post: async (url: string, body: unknown) => {
    if (url === '/api/v1/service-accounts') {
      account = { ...account, name: (body as { name: string }).name }
      calls.push(`POST ${url}`)
      return account
    }
    return change(`POST ${url} ${JSON.stringify(body)}`)
  },
  del: (url: string) => change(`DELETE ${url}`),
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', slug: 'acme', role: 'admin' } }),
}))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => '/settings/service-accounts',
  useSearchParams: () => new URLSearchParams(window.location.search),
}))
const toastError = vi.fn()
vi.mock('sonner', () => ({
  toast: { success: vi.fn(), error: (m: string) => toastError(m) },
}))
vi.mock('@/lib/permissions/hooks', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/permissions/hooks')>()),
  usePermissions: () => ({
    permissions: rights,
    can: (p: string) => rights.includes(p),
    isAdmin: () => role === 'admin',
    isLoading: false,
    tenantRole: role,
  }),
}))

function Epoch({ children }: { children: ReactNode }) {
  const { mutate } = useSWRConfig()
  useEffect(() => bindEpochMutate(mutate), [mutate])
  return children
}

const wait = { timeout: 5000 }
async function open() {
  render(
    <SWRConfig
      value={{ provider: () => new Map(), dedupingInterval: 0, shouldRetryOnError: false }}
    >
      <Epoch>
        <ServiceAccountsPage />
      </Epoch>
    </SWRConfig>
  )
  return screen.findByRole('dialog', { name: 'SIEM export' }, wait)
}
const roleNames = (list: HTMLElement) => within(list).getAllByRole('radio').length

beforeEach(() => {
  calls.length = 0
  toastError.mockClear()
  rights = ALL
  role = 'admin'
  reach = 0
  listFails = false
  refuse = undefined
  account = {
    id: 'sa1',
    name: 'SIEM export',
    owner_name: 'Alice',
    status: 'active',
    api_keys: 1,
    ai_agent: false,
    roles: [],
    teams: [],
    created_at: '2026-10-01T00:00:00Z',
  }
  window.history.replaceState(null, '', '/settings/service-accounts?account=sa1')
})

describe('the drawer of a service account', () => {
  it('opens at Access after the account is created', async () => {
    window.history.replaceState(null, '', '/settings/service-accounts')
    render(
      <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
        <Epoch>
          <ServiceAccountsPage />
        </Epoch>
      </SWRConfig>
    )
    await userEvent.click(
      (await screen.findAllByRole('button', { name: /new service account/i }, wait))[0]
    )
    const dialog = screen.getByRole('dialog')
    expect(dialog).not.toHaveTextContent(/in Roles/)
    await userEvent.type(within(dialog).getByLabelText('Name'), 'SIEM export')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Create' }))
    const drawer = await screen.findByRole('dialog', { name: 'SIEM export' }, wait)
    expect(within(drawer).getByRole('heading', { name: 'Access' })).toBeInTheDocument()
    expect(within(drawer).getByText('Service account, accountable: Alice')).toBeInTheDocument()
    expect(
      await within(drawer).findByText('Sees no assets yet. Add it to a team.')
    ).toBeInTheDocument()
    expect(within(drawer).getByText('No role yet')).toBeInTheDocument()
    expect(within(drawer).getByText('In no team yet')).toBeInTheDocument()
  })

  it('offers only roles the account may hold and the person may give, and adds one', async () => {
    const drawer = await open()
    await userEvent.click(within(drawer).getByRole('button', { name: 'Add role' }))
    const dialog = await screen.findByRole('dialog', { name: 'Add role' })
    const list = await within(dialog).findByRole('radiogroup')
    for (const name of ['Viewer', 'Remediator', 'Weekly scan']) {
      expect(within(list).getByRole('radio', { name: new RegExp(`^${name}`) })).toBeEnabled()
    }
    expect(roleNames(list)).toBe(3)
    expect(dialog).toHaveTextContent(
      'Not offered: roles for people only, roles with full access, and roles with a right you do not have.'
    )
    expect(within(dialog).getByRole('button', { name: 'Add' })).toBeDisabled()

    await userEvent.click(within(list).getByRole('radio', { name: /^Viewer/ }))
    await userEvent.click(within(dialog).getByRole('button', { name: 'Add' }))
    const held = await within(drawer).findByRole('list', { name: 'Roles' }, wait)
    expect(held).toHaveTextContent('Viewer')
    expect(calls).toContain(`POST /api/v1/users/sa1/roles {"role_id":"${VIEWER}"}`)
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Add role' })).toBeNull())
  })

  it('offers no team that sees every asset; adding one changes what the account sees', async () => {
    const drawer = await open()
    await userEvent.click(within(drawer).getByRole('button', { name: 'Add to team' }))
    const dialog = await screen.findByRole('dialog', { name: 'Add to team' })
    const list = await within(dialog).findByRole('radiogroup')
    expect(within(list).queryByRole('radio', { name: /Everything/ })).toBeNull()
    expect(roleNames(list)).toBe(2)
    expect(dialog).toHaveTextContent('Not offered: teams that see all assets.')
    await userEvent.click(within(list).getByRole('radio', { name: /Core systems/ }))
    await userEvent.click(within(dialog).getByRole('button', { name: 'Add' }))
    expect(await within(drawer).findByText('Sees 214 assets', undefined, wait)).toBeInTheDocument()
    const held = within(drawer).getByRole('list', { name: 'Teams' })
    expect(held).toHaveTextContent('Core systems')
    expect(held).toHaveTextContent('214 assets')
    expect(calls).toContain('POST /api/v1/groups/core/members {"user_id":"sa1","role":"member"}')
  })

  it('keeps the dialog open with the reason when the server refuses', async () => {
    refuse = new ApiClientError('You cannot give a role you do not hold.', 'FORBIDDEN', 403)
    const drawer = await open()
    await userEvent.click(within(drawer).getByRole('button', { name: 'Add role' }))
    const dialog = await screen.findByRole('dialog', { name: 'Add role' })
    await userEvent.click(await within(dialog).findByRole('radio', { name: /^Remediator/ }))
    await userEvent.click(within(dialog).getByRole('button', { name: 'Add' }))
    expect(await within(dialog).findByRole('alert')).toBeInTheDocument()
    expect(calls).toContain(`POST /api/v1/users/sa1/roles {"role_id":"${FIXER}"}`)
    expect(within(drawer).getByText('No role yet')).toBeInTheDocument()
  })

  it('does not add a choice the search has hidden', async () => {
    const drawer = await open()
    await userEvent.click(within(drawer).getByRole('button', { name: 'Add role' }))
    const dialog = await screen.findByRole('dialog', { name: 'Add role' })
    await userEvent.click(await within(dialog).findByRole('radio', { name: /^Remediator/ }))
    await userEvent.type(within(dialog).getByRole('searchbox'), 'weekly')
    expect(within(dialog).getAllByRole('radio')).toHaveLength(1)
    expect(within(dialog).getByRole('button', { name: 'Add' })).toBeDisabled()
  })

  it('removes a role at once, and asks before the last team goes', async () => {
    account.roles = [{ id: VIEWER, name: 'Viewer' }]
    account.teams = [{ id: 'core', name: 'Core systems' }]
    reach = 214
    const drawer = await open()
    await userEvent.click(within(drawer).getByRole('button', { name: 'Remove Viewer' }))
    expect(await within(drawer).findByText('No role yet', undefined, wait)).toBeInTheDocument()
    expect(calls).toContain(`DELETE /api/v1/users/sa1/roles/${VIEWER}`)

    await userEvent.click(within(drawer).getByRole('button', { name: 'Remove Core systems' }))
    const confirm = await screen.findByRole('alertdialog')
    expect(confirm).toHaveTextContent('Remove from the team Core systems?')
    expect(confirm).toHaveTextContent('its key still works but reads nothing.')
    expect(calls.some((c) => c.startsWith('DELETE /api/v1/groups'))).toBe(false)
    await userEvent.click(within(confirm).getByRole('button', { name: 'Remove' }))
    expect(await within(drawer).findByText('In no team yet', undefined, wait)).toBeInTheDocument()
    expect(calls).toContain('DELETE /api/v1/groups/core/members/sa1')
  })

  it('removes one of several teams without asking', async () => {
    account.teams = [
      { id: 'core', name: 'Core systems' },
      { id: 'pay', name: 'Payments' },
    ]
    const drawer = await open()
    await userEvent.click(within(drawer).getByRole('button', { name: 'Remove Payments' }))
    await waitFor(() => expect(within(drawer).queryByText('Payments')).toBeNull(), wait)
    expect(screen.queryByRole('alertdialog')).toBeNull()
  })

  it('shows roles and teams without buttons to who may only manage accounts', async () => {
    rights = ['team:members:read', 'service_accounts:manage']
    role = 'member'
    account.roles = [{ id: VIEWER, name: 'Viewer' }]
    account.teams = [{ id: 'core', name: 'Core systems' }]
    const drawer = await open()
    expect(within(drawer).getByRole('list', { name: 'Roles' })).toHaveTextContent('Viewer')
    expect(within(drawer).getByRole('list', { name: 'Teams' })).toHaveTextContent('Core systems')
    expect(drawer).toHaveTextContent(
      'View only. Giving roles and teams needs a right you do not have.'
    )
    expect(within(drawer).queryByRole('button', { name: /Add|Remove|Generate/ })).toBeNull()
    // What they may not read is not asked for, and leaves no line behind.
    expect(screen.queryByTestId('account-reach')).toBeNull()
    expect(calls.filter((c) => !c.startsWith('GET /api/v1/service-accounts'))).toEqual([])
    expect(calls.some((c) => c.includes('api-keys'))).toBe(false)
  })

  it('has buttons only for the part the person has the right to', async () => {
    rights = ALL.filter((p) => p !== 'team:groups:members')
    const drawer = await open()
    expect(within(drawer).getByRole('button', { name: 'Add role' })).toBeInTheDocument()
    expect(within(drawer).queryByRole('button', { name: 'Add to team' })).toBeNull()
    expect(drawer).not.toHaveTextContent('View only')
  })

  it('only shows the account of an AI, and leads to its page', async () => {
    account.ai_agent = true
    account.roles = [{ id: VIEWER, name: 'Viewer' }]
    account.teams = [{ id: 'core', name: 'Core systems' }]
    const drawer = await open()
    expect(drawer).toHaveTextContent('This is the account of an AI.')
    expect(within(drawer).getByRole('link', { name: 'Open AI settings' })).toHaveAttribute(
      'href',
      '/settings/ai#ai-agents'
    )
    expect(within(drawer).getByRole('list', { name: 'Roles' })).toHaveTextContent('Viewer')
    expect(within(drawer).queryByRole('button', { name: /Add|Remove|Generate/ })).toBeNull()
  })

  it('says the roles and teams are not known when a later read fails, and keeps the keys', async () => {
    account.roles = [{ id: VIEWER, name: 'Viewer' }]
    const drawer = await open()
    listFails = true
    await userEvent.click(within(drawer).getByRole('button', { name: 'Remove Viewer' }))
    expect(
      await within(drawer).findByText(
        'The roles and teams of this account could not be loaded.',
        undefined,
        wait
      )
    ).toBeInTheDocument()
    expect(within(drawer).queryByRole('heading', { name: 'Access' })).toBeNull()
    expect(within(drawer).getByText('connector')).toBeInTheDocument()
    // The role was removed: a failed read is not told as a failed change.
    expect(toastError).not.toHaveBeenCalled()
    listFails = false
    await userEvent.click(within(drawer).getByRole('button', { name: 'Retry' }))
    expect(await within(drawer).findByText('No role yet', undefined, wait)).toBeInTheDocument()
  })
})
