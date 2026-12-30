/**
 * An application on another machine than the browser: one question changes the
 * steps, and only steps that were run are shown as working.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import type { McpOrgClient, McpStatus } from '../api/connections'

let clients: McpOrgClient[] = []
vi.mock('../api/connections', () => ({
  useOrgClients: (on: boolean) => ({ data: on ? { data: clients } : undefined, isLoading: false }),
  useMyReach: () => ({ data: undefined }),
  createOrgClient: vi.fn(),
  fetchMyConnections: vi.fn(async () => ({ data: [] })),
}))
vi.mock('@/features/api-keys/api/use-api-keys', () => ({
  useCreateApiKey: () => ({ trigger: vi.fn(), isMutating: false }),
  useApiKeyPolicy: () => ({ data: { max_lifetime_days: 90 } }),
}))
vi.mock('@/features/ai-access/api/use-ai-access', () => ({
  useOwnAccess: () => ({ data: undefined }),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

import { ConnectPanel } from '../components/connect-panel'

Element.prototype.scrollIntoView ??= () => {}

const ADDRESS = 'https://ctem.example.internal'
const PIN = '3f1a92c47b0ed581a6f30c29e47d18bb5e60c1f72d948a3bf05c6172b9de4408'

function show(
  status: Partial<McpStatus> = {},
  { admin = false, query = '' }: { admin?: boolean; query?: string } = {}
) {
  window.history.replaceState(null, '', `/settings/mcp${query}`)
  return render(
    <ConnectPanel
      orgName="Example Ltd"
      canWriteKeys={admin}
      canReadClients={admin}
      canRegister={admin}
      canJoin={admin}
      status={{
        enabled: true,
        api_keys_allowed: true,
        sign_in: 'on',
        address: ADDRESS,
        address_internal: true,
        private_ca: [PIN],
        ...status,
      }}
    />
  )
}
const pick = (name: string) => userEvent.click(screen.getByRole('radio', { name }))
const press = (name: string | RegExp) => userEvent.click(screen.getByRole('button', { name }))
const asks = (app: string) => screen.queryByRole('radiogroup', { name: `Where does ${app} run?` })
const step = (n: number) => screen.getAllByRole('listitem').filter((l) => l.dataset.state)[n - 1]
const code = () =>
  screen
    .getAllByRole('region')
    .map((r) => r.textContent)
    .join('\n')

beforeEach(() => {
  clients = []
})

describe('where the application runs', () => {
  it('is asked above the steps, starts with this computer, and stays in the address', async () => {
    show()
    expect(asks('Claude Code')).toBeVisible()
    expect(screen.getByRole('radio', { name: 'This computer' })).toBeChecked()
    expect(code()).not.toContain('--no-browser')
    await pick('Another machine')
    expect(window.location.search).toBe('?machine=other')
    expect(within(step(1)).getByRole('button', { name: 'Check that machine' })).toHaveAttribute(
      'aria-expanded',
      'true'
    )
    // The answer holds for the next application too.
    await pick('Codex')
    expect(screen.getByRole('radio', { name: 'Another machine' })).toBeChecked()
  })

  it('is answered with the keyboard', async () => {
    show()
    screen.getByRole('radio', { name: 'This computer' }).focus()
    await userEvent.keyboard('{ArrowRight>}')
    expect(await screen.findByRole('button', { name: 'Check that machine' })).toBeVisible()
  })

  it('is not asked for an application that calls from the internet', async () => {
    show({}, { query: '?machine=other' })
    await pick('Claude app (web, desktop)')
    expect(screen.queryByRole('radio', { name: 'Another machine' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Check that machine' })).toBeNull()
  })
})

describe('Claude Code on another machine', () => {
  beforeEach(() => void show({}, { query: '?machine=other' }))

  it('checks the machine first, with what each answer means', () => {
    expect(code()).toContain(
      `curl -sS -o /dev/null -w '%{http_code}\\n' ${ADDRESS}/.well-known/oauth-protected-resource/api/v1/mcp`
    )
    expect(screen.getByText('200')).toBeVisible()
    expect(screen.getByText('SSL certificate problem')).toBeVisible()
    expect(screen.getByRole('link', { name: 'Download the certificate' })).toBeVisible()
    expect(code()).toContain('scp openctem-platform-ca.pem you@that-machine:')
    expect(code()).toContain(
      "echo 'export NODE_EXTRA_CA_CERTS=~/openctem-platform-ca.pem' >> ~/.bashrc"
    )
    expect(screen.getByText(/Could not resolve host/)).toBeVisible()
    expect(screen.getByText(/the computer you sit at/)).toBeVisible()
  })

  it('signs in by pasting the address back, and warns not to share it', async () => {
    await press('Next')
    expect(code()).toContain('claude mcp add-json --scope user openctem')
    expect(code()).toContain('claude mcp login openctem --no-browser')
    expect(screen.getByText(/ssh -t or docker exec -it/)).toBeVisible()
    expect(screen.getByText(/The next page does not load. That is right./)).toBeVisible()
    expect(screen.getByText(/within 1 minute/)).toBeVisible()
    expect(screen.getByText(/Send that address to nobody/)).toBeVisible()
    expect(code()).not.toContain('ssh -L')
  })

  it('shows every way to sign in, and the steps of the chosen one only', async () => {
    await press('Next')
    const names = within(screen.getByRole('radiogroup', { name: 'How do you want to sign in?' }))
      .getAllByRole('radio')
      .map((r) => r.textContent)
    expect(names).toEqual([
      'Paste the address',
      'Through SSH',
      'On that machine itself',
      'With a code',
    ])
    expect(screen.getByRole('radio', { name: 'Paste the address' })).toBeChecked()
    expect(screen.getByText('Works everywhere, with nothing to prepare.')).toBeVisible()
    expect(code()).not.toContain('ssh -L')
    expect(code()).not.toContain('mcp-remote')
  })

  it('pastes into a Claude that already runs, too', async () => {
    await press('Next')
    expect(screen.getByText(/type \/mcp, choose openctem, then Authenticate/)).toBeVisible()
  })

  it('goes through SSH: removes an older entry first, nothing to paste', async () => {
    await press('Next')
    await pick('Through SSH')
    expect(window.location.search).toContain('signin=ssh')
    expect(screen.getByText('Nothing to paste. You need SSH to that machine.')).toBeVisible()
    const all = code()
    expect(all).toContain('ssh -L 33418:127.0.0.1:33418 you@that-machine')
    expect(all).toContain('"callbackPort":33418')
    expect(screen.getByText(/Is openctem already added there\?/)).toBeVisible()
    const remove = all.indexOf('claude mcp remove --scope user openctem')
    expect(remove).toBeGreaterThan(-1)
    expect(remove).toBeLessThan(all.indexOf('claude mcp add-json'))
    expect(screen.queryByText(/The next page does not load/)).toBeNull()
  })

  it('does it all on that machine when it has a browser', async () => {
    await press('Next')
    await pick('On that machine itself')
    expect(screen.getByText('For a machine with its own screen and browser.')).toBeVisible()
    expect(code()).toContain('claude mcp login openctem')
    expect(code()).not.toContain('--no-browser')
    expect(screen.queryByText(/The next page does not load/)).toBeNull()
  })

  it('signs in with a code last, and says that it only reads', async () => {
    await press('Next')
    await pick('With a code')
    expect(screen.getByText('Only reads. Needs npm and a way to the internet.')).toBeVisible()
    expect(code()).toContain('mcp-remote')
    expect(code()).not.toContain('claude mcp login')
  })

  it('moves between the ways with the keyboard', async () => {
    await press('Next')
    screen.getByRole('radio', { name: 'Paste the address' }).focus()
    await userEvent.keyboard('{ArrowRight>}')
    expect(screen.getByRole('radio', { name: 'Through SSH' })).toBeChecked()
  })

  it('says why the page does not load, and that only the sign-in needs a browser', async () => {
    expect(screen.getByText(/Only the sign-in needs a browser/)).toBeVisible()
    await press('Next')
    expect(screen.getByText(/It goes to localhost, the computer your browser runs on/)).toBeVisible()
  })

  it('says we ran it, with the sign-in', () => {
    expect(screen.getByText(/We ran these steps with version 2.1.358/)).toBeVisible()
  })
})

it('does not offer the code where the organization refuses it', async () => {
  show({ device_flow_allowed: false }, { query: '?machine=other' })
  await press('Next')
  expect(screen.getByRole('radio', { name: 'Through SSH' })).toBeVisible()
  expect(screen.queryByRole('radio', { name: 'With a code' })).toBeNull()
})

it.each(['code', 'nonsense'])('falls back to pasting for signin=%s it cannot offer', (way) => {
  show({ device_flow_allowed: false }, { query: `?machine=other&signin=${way}` })
  expect(screen.getByRole('radio', { name: 'Paste the address' })).toBeChecked()
  expect(code()).not.toContain('mcp-remote')
})

it('opens at the sign-in from a link that names a way', () => {
  show({}, { query: '?machine=other&signin=paste' })
  expect(screen.getByRole('button', { name: 'Connect and sign in' })).toHaveAttribute(
    'aria-expanded',
    'true'
  )
  expect(screen.getByRole('radio', { name: 'Paste the address' })).toBeVisible()
})

it('names the case in plain words before anything is opened', () => {
  show()
  expect(
    screen.getByText(/In a virtual machine, over SSH or in a container, while your browser is here/)
  ).toBeVisible()
})

it('names no download where the certificate is not the one of the installation', () => {
  show({ private_ca: null }, { query: '?machine=other' })
  expect(screen.getByText('SSL certificate problem')).toBeVisible()
  expect(screen.queryByRole('link', { name: 'Download the certificate' })).toBeNull()
  expect(code()).not.toContain('scp ')
})

it('Codex: its own variable, and what the server must read', async () => {
  show({}, { query: '?machine=other' })
  await pick('Codex')
  expect(code()).toContain("echo 'export SSL_CERT_FILE=~/openctem-platform-ca.pem' >> ~/.bashrc")
  expect(screen.getByText(/must be able to read chatgpt.com/)).toBeVisible()
  await press('Next')
  expect(code()).toContain(`codex mcp add openctem --url ${ADDRESS}/api/v1/mcp`)
  expect(code()).toContain('codex mcp login openctem --no-browser --scopes mcp:read,mcp:write')
  expect(screen.getByText(/Codex does not show what you paste/)).toBeVisible()
  expect(screen.queryByRole('radio', { name: 'Through SSH' })).toBeNull()
})

describe('OpenCode', () => {
  it('needs a registered id, then the port over SSH', async () => {
    show({}, { query: '?machine=other' })
    await pick('OpenCode')
    expect(screen.getByText(/An administrator must register OpenCode first/)).toBeVisible()
    await press('Next')
    expect(code()).toContain('http://127.0.0.1:19876/mcp/oauth/callback')
    expect(code()).toContain('"clientId": "CLIENT_ID"')
    expect(code()).toContain('ssh -L 19876:127.0.0.1:19876 you@that-machine')
    expect(code()).toContain('opencode mcp auth openctem')
    expect(code()).not.toContain('--no-browser')
  })

  it.each(['', '?machine=other'])('has the id in place for who may read it (%s)', async (query) => {
    clients = [
      { id: 'o', client_id: 'octc_open', name: 'OpenCode', redirect_uris: [], created_at: '' },
    ]
    show({}, { admin: true, query })
    await pick('OpenCode')
    await press('Next')
    expect(code()).toContain('"clientId": "octc_open"')
  })
})

describe('an application we did not try on another machine', () => {
  it.each(['Cursor', 'VS Code', 'Copilot CLI', 'Gemini CLI', 'Kiro', 'goose'])(
    '%s: says so and names the way that works',
    async (app) => {
      show({}, { query: '?machine=other' })
      // The rest of the list is one press away on a phone; here all show.
      await pick(app)
      expect(screen.getByText(`We have not tried ${app} on another machine.`)).toBeVisible()
      expect(screen.queryByRole('button', { name: 'Check that machine' })).toBeNull()
      expect(screen.queryAllByRole('listitem')).toHaveLength(0)
      await press('Use Claude Code')
      expect(screen.getByRole('button', { name: 'Check that machine' })).toBeVisible()
    }
  )

  it('keeps the bridge folded, tried by itself only', async () => {
    show({}, { query: '?machine=other' })
    await pick('Cursor')
    await press(/mcp-remote/)
    expect(code()).toContain('--device-code')
    expect(screen.getByText(/We ran the bridge by itself, not inside Cursor/)).toBeVisible()
  })
})

describe('the address itself', () => {
  it('http://localhost: the other machine has to see the same address first', () => {
    show({ address: 'http://localhost:8080', private_ca: null }, { query: '?machine=other' })
    expect(screen.getByText(/exists only on the machine that runs OpenCTEM/)).toBeVisible()
    expect(code()).toContain('ssh -R 8080:127.0.0.1:8080 you@that-machine')
  })

  it('says nothing of it on this computer', () => {
    show({ address: 'http://localhost:8080', private_ca: null })
    expect(screen.queryByText(/exists only on the machine/)).toBeNull()
  })

  it('http elsewhere: https in front', () => {
    show({ address: 'http://ctem.example.internal', sign_in: 'no_https_address' }, { admin: true })
    expect(screen.getByTestId('mcp-sign-in-off')).toHaveTextContent(
      'must put https in front of OpenCTEM and change the address.'
    )
  })
})

describe('Allow was pressed and the application still waits', () => {
  it('stands first in the list and leads to the steps for another machine', async () => {
    show()
    await press('It does not connect?')
    const list = screen
      .getByText('Choose what you see.')
      .parentElement!.querySelectorAll('li button')
    expect(list[0]).toHaveTextContent('You pressed Allow, but the application still waits')
    await userEvent.click(list[0])
    await press('Steps for another machine')
    expect(window.location.search).toBe('?machine=other')
    expect(screen.getByRole('button', { name: 'Connect and sign in' })).toHaveAttribute(
      'aria-expanded',
      'true'
    )
  })
})

it("asks the same question for an AI agent of one's own", async () => {
  show({}, { query: '?way=own&machine=other' })
  await press('Sign in')
  expect(asks('your AI agent')).toBeVisible()
  expect(screen.getByRole('radio', { name: 'Another machine' })).toBeChecked()
  expect(screen.getByText(/ssh -N -L 33418:127.0.0.1:33418/)).toBeVisible()
})
