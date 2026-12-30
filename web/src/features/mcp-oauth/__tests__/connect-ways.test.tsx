/**
 * Connect: one question first, then only the steps of that answer. What a
 * person may not do is said with whom to ask; a tick is only what the server
 * knows; the way out of "0 assets" is one that works for this person.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import type { McpOrgClient, McpReach } from '../api/connections'

const create = vi.hoisted(() => vi.fn())
const mint = vi.hoisted(() => vi.fn())
const mine = vi.hoisted(() => vi.fn())
let clients: McpOrgClient[] = []
let reach: McpReach | undefined
const asked = { clients: false, reach: false }

vi.mock('../api/connections', () => ({
  useOrgClients: (on: boolean) => {
    asked.clients ||= on
    return { data: on ? { data: clients } : undefined, isLoading: false }
  },
  useMyReach: (on: boolean) => {
    asked.reach ||= on
    return { data: on ? reach : undefined }
  },
  createOrgClient: (name: string, uris: string[]) => create(name, uris),
  fetchMyConnections: () => mine(),
}))
vi.mock('@/features/api-keys/api/use-api-keys', () => ({
  useCreateApiKey: () => ({ trigger: mint, isMutating: false }),
  useApiKeyPolicy: () => ({ data: { max_lifetime_days: 90 } }),
}))
let own: { role: string; can_change: boolean } | undefined
vi.mock('@/features/ai-access/api/use-ai-access', () => ({ useOwnAccess: () => ({ data: own }) }))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('@/lib/clipboard', () => ({ copyToClipboard: vi.fn(async () => true) }))

import { copyToClipboard } from '@/lib/clipboard'
import { ConnectPanel } from '../components/connect-panel'

Element.prototype.scrollIntoView ??= () => {}

const client = (id: string, name: string, at = '2026-01-01T00:00:00Z'): McpOrgClient => ({
  id,
  client_id: `octc_${id}`,
  name,
  redirect_uris: ['http://127.0.0.1:4100/back'],
  created_at: at,
})
const member = {
  orgName: 'Example Ltd',
  canWriteKeys: false,
  canReadClients: false,
  canRegister: false,
  canJoin: false,
  status: { enabled: true, api_keys_allowed: true, device_flow_allowed: true },
}
const admin = {
  ...member,
  canWriteKeys: true,
  canReadClients: true,
  canRegister: true,
  canJoin: true,
  onOpenTab: vi.fn(),
}
const step = (name: RegExp) => screen.getByRole('button', { name, expanded: undefined })
const openStep = () => screen.getByTestId('mcp-own-way').dataset.step

function show(props: Partial<typeof admin> & { severalOrganizations?: boolean }, way = '') {
  window.history.replaceState(null, '', `/settings/mcp${way && `?way=${way}`}`)
  return render(<ConnectPanel {...member} {...props} />)
}

beforeEach(() => {
  vi.clearAllMocks()
  own = { role: 'use', can_change: false }
  clients = []
  reach = { visible_assets: 0, full_data: false }
  asked.clients = asked.reach = false
  mine.mockResolvedValue({ data: [] })
})

describe('where the AI runs', () => {
  it('starts with a ready-made application, and reads nothing the answer does not need', async () => {
    show(admin)
    const way = screen.getByRole('combobox', { name: 'Where does your AI run?' })
    expect(way).toHaveTextContent('In a ready-made AI application')
    expect(asked).toEqual({ clients: false, reach: false })
    await userEvent.click(way)
    await userEvent.click(await screen.findByRole('option', { name: 'In your own AI agent' }))
    expect(window.location.search).toBe('?way=own')
    expect(openStep()).toBe('1')
  })
})

describe('not on the list of who can use AI', () => {
  const line = /gets no answers until an owner or administrator adds you/
  it('says so, with the way to the list only for who may change it', () => {
    own = { role: 'none', can_change: false }
    const { unmount } = show(member)
    expect(screen.getByText(line)).toBeVisible()
    expect(screen.queryByRole('link', { name: 'Open the list' })).toBeNull()
    unmount()
    own = { role: 'none', can_change: true }
    show(admin)
    expect(screen.getByRole('link', { name: 'Open the list' })).toHaveAttribute(
      'href',
      '/settings/ai/access'
    )
  })
  it('says nothing to who is on it, or while it is not known', () => {
    const { unmount } = show(member)
    expect(screen.queryByText(line)).toBeNull()
    unmount()
    own = undefined
    show(member)
    expect(screen.queryByText(line)).toBeNull()
  })
})

describe("an AI agent of one's own", () => {
  it('tells a member whom to ask, with both addresses, and never asks for the list', () => {
    show(member, 'own')
    expect(screen.getByText(/An owner or administrator of Example Ltd registers it/)).toBeVisible()
    const message = screen.getByText(/Could you register an AI agent/)
    expect(message).toHaveTextContent('http://127.0.0.1:33418/callback')
    expect(message).toHaveTextContent('http://localhost:33418/callback')
    // Only the step's own heading, no button to register.
    expect(screen.getAllByRole('button', { name: 'Register the AI agent' })).toHaveLength(1)
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(asked.clients).toBe(false)
  })

  it('registers, shows the client id large, then goes on with step 2', async () => {
    const user = userEvent.setup()
    create.mockImplementation(async (name: string, uris: string[]) => {
      clients = [{ ...client('new', name), redirect_uris: uris }]
      return clients[0]
    })
    show(admin, 'own')
    const buttons = screen.getAllByRole('button', { name: 'Register the AI agent' })
    await user.click(buttons[buttons.length - 1])
    const dialog = await screen.findByRole('dialog')
    await user.type(within(dialog).getByLabelText('Name'), 'Analysis')
    await user.click(within(dialog).getByRole('button', { name: 'Register' }))
    expect(create).toHaveBeenCalledWith('Analysis', [
      'http://127.0.0.1:33418/callback',
      'http://localhost:33418/callback',
    ])
    expect(await within(dialog).findByText('Analysis is registered')).toBeInTheDocument()
    // People compare the id by eye: it scrolls and never breaks.
    expect(within(dialog).getByText('octc_new')).toHaveClass('whitespace-nowrap', 'overflow-x-auto')
    await user.click(within(dialog).getByRole('button', { name: 'Go to the next step' }))
    expect(openStep()).toBe('2')
    expect(screen.getByText('octc_new')).toBeInTheDocument()
    expect(screen.getAllByRole('listitem')[0]).toHaveAttribute('data-state', 'done')
  })

  it('explains an address the server refuses while it is typed', async () => {
    const user = userEvent.setup()
    show(admin, 'own')
    const buttons = screen.getAllByRole('button', { name: 'Register the AI agent' })
    await user.click(buttons[buttons.length - 1])
    const dialog = await screen.findByRole('dialog')
    await user.type(within(dialog).getByLabelText('Name'), 'Analysis')
    const field = within(dialog).getByLabelText(/Return addresses/)
    const register = within(dialog).getByRole('button', { name: 'Register' })
    await user.clear(field)
    await user.type(field, 'http://192.0.2.10/callback')
    expect(within(dialog).getByRole('alert')).toHaveTextContent(
      /others on the network could read the sign-in code. Use https for http:\/\/192.0.2.10/
    )
    // Pressing goes to the field and sends nothing.
    await user.click(register)
    await waitFor(() => expect(field).toHaveFocus())
    expect(create).not.toHaveBeenCalled()
    await user.clear(field)
    await user.type(field, 'https://192.0.2.10/callback')
    expect(within(dialog).queryByRole('alert')).toBeNull()
  })

  it('says what is missing when it is pressed too early', async () => {
    const user = userEvent.setup()
    show(admin, 'own')
    const buttons = screen.getAllByRole('button', { name: 'Register the AI agent' })
    await user.click(buttons[buttons.length - 1])
    const dialog = await screen.findByRole('dialog')
    await user.clear(within(dialog).getByLabelText(/Return addresses/))
    await user.click(within(dialog).getByRole('button', { name: 'Register' }))
    expect(within(dialog).getByText('Give it a name')).toBeInTheDocument()
    expect(within(dialog).getByText('Enter at least one address')).toBeInTheDocument()
    await waitFor(() => expect(within(dialog).getByLabelText('Name')).toHaveFocus())
    expect(create).not.toHaveBeenCalled()
  })

  it('opens the first step the server does not know as done, warning of 0 assets', () => {
    clients = [client('a', 'Older'), client('b', 'Newer', '2026-02-01T00:00:00Z')]
    show(admin, 'own')
    expect(openStep()).toBe('2')
    expect(screen.getByText('octc_b')).toBeInTheDocument()
    expect(screen.getByText('http://127.0.0.1:4100/back')).toBeInTheDocument()
    expect(screen.getByText('0 assets')).toBeInTheDocument()
    const states = screen.getAllByRole('listitem').map((l) => l.dataset.state)
    expect(states).toEqual(['done', 'todo', 'todo', 'todo', 'todo'])
  })

  it('warns of 0 assets only for a person who does not read everything', async () => {
    const user = userEvent.setup()
    const { unmount } = show(member, 'own')
    await user.click(step(/Choose the data it sees/))
    expect(screen.getByText(/Ask an administrator to add you to a team/)).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Join a team' })).toBeNull()
    unmount()
    reach = { visible_assets: 0, full_data: true }
    show(admin, 'own')
    await user.click(step(/Choose the data it sees/))
    expect(screen.queryByTestId('mcp-no-assets')).toBeNull()
    expect(screen.queryByText('0 assets')).toBeNull()
    expect(screen.getByText('It reads what you can read in the console.')).toBeInTheDocument()
  })

  it('ticks a sign-in only for this application', async () => {
    const user = userEvent.setup()
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => ({ ok: true, json: async () => ({}) }))
    )
    clients = [client('a', 'Analysis')]
    reach = { visible_assets: 128, full_data: false }
    const seen = (id: string) => ({
      data: [
        {
          id: 'g',
          client_id: id,
          client_name: 'x',
          client_kind: 'organization',
          created_at: '2026-01-02T00:00:00Z',
        },
      ],
    })
    mine.mockResolvedValueOnce(seen('octc_other')).mockResolvedValueOnce(seen('octc_a'))
    show(admin, 'own')
    expect(screen.getByText('128 assets')).toBeInTheDocument()
    await user.click(step(/^Check$/))
    await user.click(screen.getByRole('button', { name: 'Test connection' }))
    await screen.findByText(/Your newest connection/)
    const states = () => screen.getAllByRole('listitem').map((l) => l.dataset.state)
    expect(states().filter((s) => s === 'done')).toHaveLength(2)
    await user.click(screen.getByRole('button', { name: 'Test again' }))
    await vi.waitFor(() => expect(states().filter((s) => s === 'done')).toHaveLength(5))
    vi.unstubAllGlobals()
  })

  it('does not offer a code the policy refuses', async () => {
    const user = userEvent.setup()
    show({ status: { ...member.status, device_flow_allowed: false } }, 'own')
    await user.click(step(/^Sign in$/))
    await user.click(screen.getByRole('radio', { name: 'Another machine' }))
    expect(screen.getByRole('radio', { name: 'Enter a code' })).toBeDisabled()
    expect(screen.getByText(/does not allow signing in with a code/)).toBeInTheDocument()
    expect(screen.getByText(/ssh -N -L 33418:127.0.0.1:33418/)).toBeInTheDocument()
    await user.click(screen.getByRole('radio', { name: 'Paste the address' }))
    expect(screen.getByText(/Never send this address to anyone/)).toBeInTheDocument()
  })

  it('puts a copy button right behind each value, none behind the transport', () => {
    clients = [client('a', 'Analysis')]
    show(admin, 'own')
    expect(screen.getByRole('button', { name: 'Copy Address' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Copy Client id' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Copy Transport' })).toBeNull()
    const value = screen.getByText('octc_a')
    expect(value.nextElementSibling).toBe(screen.getByRole('button', { name: 'Copy Client id' }))
  })

  it('breaks an address after its slashes and copies it exactly', async () => {
    const user = userEvent.setup()
    const address = `${window.location.origin}/api/v1/mcp`
    clients = [client('a', 'Analysis')]
    show(admin, 'own')
    const copy = screen.getByRole('button', { name: 'Copy Address' })
    const shown = copy.previousElementSibling!
    const lines = shown.innerHTML.split(/<wbr[^>]*>/)
    expect(lines.length).toBeGreaterThan(3)
    for (const line of lines.slice(0, -1)) expect(line).toMatch(/^[^/]*\/{1,2}$/)
    expect(shown.textContent).toBe(address)
    await user.click(copy)
    expect(copyToClipboard).toHaveBeenLastCalledWith(address)
    // A code stays in one piece.
    expect(screen.getByText('octc_a').querySelector('wbr')).toBeNull()
  })
})

describe('a job without a person', () => {
  it('says so instead of steps when the organization refuses keys', () => {
    show({ ...admin, status: { ...member.status, api_keys_allowed: false } }, 'job')
    expect(screen.getByRole('note')).toHaveTextContent(/does not allow API keys here/)
    expect(screen.queryByRole('button', { name: 'Generate key' })).toBeNull()
  })

  it('tells a person without the right whom to ask', () => {
    show(member, 'job')
    expect(screen.getByText(/You may not make API keys. Ask an owner/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Generate key' })).toBeNull()
  })

  it('warns of 0 assets before the key is made, with ways out that work', async () => {
    const user = userEvent.setup()
    reach = { visible_assets: 0, full_data: true }
    show(admin, 'job')
    await user.click(screen.getByRole('button', { name: 'Generate key' }))
    const note = screen.getByTestId('mcp-no-assets')
    expect(note).toHaveTextContent('This key will see 0 assets')
    expect(within(note).getByRole('link', { name: 'Join a team' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Generate anyway' })).toBeInTheDocument()
    // A pentest key reads campaigns: the assets say nothing about it.
    await user.click(screen.getByRole('radio', { name: /Write pentest reports/ }))
    expect(screen.queryByTestId('mcp-no-assets')).toBeNull()
    await user.click(screen.getByRole('radio', { name: /Read findings and assets/ }))
    await user.click(screen.getByRole('button', { name: 'Sign in with the browser' }))
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(screen.getByTestId('mcp-own-way')).toBeInTheDocument()
  })

  it('offers no browser sign-in to a role it would not help', async () => {
    show({ canWriteKeys: true }, 'job')
    await userEvent.click(screen.getByRole('button', { name: 'Generate key' }))
    expect(screen.getByTestId('mcp-no-assets')).toHaveTextContent(/Ask an administrator/)
    expect(screen.queryByRole('button', { name: 'Sign in with the browser' })).toBeNull()
  })

  it('shows the new key once, to be stored, and in no command', async () => {
    const user = userEvent.setup()
    reach = { visible_assets: 3, full_data: false }
    mint.mockResolvedValue({ key: 'oct_made_up_value' })
    show(admin, 'job')
    await user.click(screen.getByRole('button', { name: 'Generate key' }))
    expect(screen.getByText(/This key will see 3 assets/)).toBeInTheDocument()
    await user.click(
      within(screen.getByRole('dialog')).getByRole('button', { name: 'Generate key' })
    )
    expect(await screen.findByText('oct_made_up_value')).toBeInTheDocument()
    expect(screen.getByRole('status')).toHaveTextContent('it is shown only once')
    await user.click(step(/^Try the key$/))
    expect(screen.queryByText(/oct_made_up_value/)).toBeNull()
    expect(screen.getByText(/Bearer \$OPENCTEM_KEY/)).toHaveTextContent(/tools\/list/)
    await user.click(step(/^Fill in the settings of the AI$/))
    expect(screen.queryByText(/oct_made_up_value/)).toBeNull()
  })
})

describe('it does not connect', () => {
  it('opens the entry of a check that failed', async () => {
    const user = userEvent.setup()
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => ({ ok: false, json: async () => ({}) }))
    )
    show(member, 'own')
    await user.click(step(/^Check$/))
    await user.click(screen.getByRole('button', { name: 'Test connection' }))
    await user.click(await screen.findByRole('button', { name: 'See what to do' }))
    expect(
      screen.getByRole('button', { name: /403, "Cross-origin request refused"/ })
    ).toHaveAttribute('aria-expanded', 'true')
    expect(screen.getByText(/Wrong address. Use exactly this one/)).toBeInTheDocument()
    vi.unstubAllGlobals()
  })

  it('leads an administrator to the tabs, a member to their connections', async () => {
    const user = userEvent.setup()
    const { unmount } = show(admin)
    await user.click(screen.getByRole('button', { name: 'It does not connect?' }))
    await user.click(screen.getByRole('button', { name: /Cannot connect the application/ }))
    await user.click(screen.getByRole('button', { name: 'See the registered addresses' }))
    expect(admin.onOpenTab).toHaveBeenCalledWith('applications')
    unmount()
    show(member)
    await user.click(screen.getByRole('button', { name: 'It does not connect?' }))
    await user.click(screen.getByRole('button', { name: 'Tools are missing' }))
    expect(screen.queryByRole('button', { name: 'Open Policy' })).toBeNull()
  })
})

describe('a person in several organizations', () => {
  const line = /One connection reaches one organization/
  const appLine = /Claude and Cursor accept an address only once/
  const ownLine = /Do not add this address under two names/

  it('is told a ready-made application holds one organization at a time', () => {
    show({ ...member, severalOrganizations: true })
    expect(screen.getByText(line)).toBeVisible()
    expect(screen.getByText(appLine)).toBeVisible()
    expect(screen.queryByText(ownLine)).toBeNull()
  })

  it('is not told to use two names on one address in an own agent', () => {
    show({ ...member, severalOrganizations: true }, 'own')
    expect(screen.getByText(line)).toBeVisible()
    expect(screen.getByText(ownLine)).toBeVisible()
    expect(screen.queryByText(appLine)).toBeNull()
  })

  it('says nothing about it to someone in one organization, or for a key', () => {
    const { unmount } = show(member)
    expect(screen.queryByText(line)).toBeNull()
    unmount()
    show({ ...member, severalOrganizations: true }, 'job')
    expect(screen.queryByText(line)).toBeNull()
  })
})
