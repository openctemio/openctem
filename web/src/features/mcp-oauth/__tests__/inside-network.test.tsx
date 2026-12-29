/**
 * Connect, on an installation inside a network: the address applications must
 * use, which of them can reach it, the certificate, and what is left when
 * signing in cannot work.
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
import { APPLICATION_IDS, buildSetup } from '../lib/client-setup'
import { describeInstallation, fingerprintGroups } from '../lib/installation'

Element.prototype.scrollIntoView ??= () => {}

const PIN = '3f1a92c47b0ed581a6f30c29e47d18bb5e60c1f72d948a3bf05c6172b9de4408'
const HERE = window.location.origin

function show(
  status: Partial<McpStatus>,
  { admin = false, way = '' }: { admin?: boolean; way?: string } = {}
) {
  window.history.replaceState(null, '', `/settings/mcp${way && `?way=${way}`}`)
  return render(
    <ConnectPanel
      orgName="Example Ltd"
      canWriteKeys={admin}
      canReadClients={admin}
      canRegister={admin}
      canJoin={admin}
      status={{ enabled: true, api_keys_allowed: true, sign_in: 'on', ...status }}
    />
  )
}
const pick = (name: string) => userEvent.click(screen.getByRole('radio', { name }))
const press = (name: string | RegExp) => userEvent.click(screen.getByRole('button', { name }))
const internetApp = 'Claude app (web, desktop)'

beforeEach(() => {
  clients = []
})

describe('the address', () => {
  it('is that of the installation in every command, not that of the page', () => {
    show({ address: 'https://ctem.example.internal', address_internal: true })
    expect(
      screen.getByText(`You opened this page as ${HERE}. Applications must use the address above.`)
    ).toBeVisible()
    expect(screen.getByText(/claude mcp add/)).toHaveTextContent(
      '"url":"https://ctem.example.internal/api/v1/mcp"'
    )
    for (const block of screen.getAllByRole('region')) expect(block).not.toHaveTextContent(HERE)
  })

  it('says nothing when the page was opened at it, or the server is older', () => {
    const { unmount } = show({ address: HERE })
    expect(screen.queryByText(/You opened this page as/)).toBeNull()
    unmount()
    show({ sign_in: undefined })
    expect(screen.queryByText(/You opened this page as/)).toBeNull()
    expect(screen.getByText(new RegExp(`claude mcp add-json .*${HERE}/api/v1/mcp`))).toBeVisible()
  })

  it('shows no command while it is not known', () => {
    render(
      <ConnectPanel
        orgName="Example Ltd"
        canWriteKeys={false}
        canReadClients={false}
        canRegister={false}
        canJoin={false}
        statusLoading
      />
    )
    expect(screen.queryByText(/claude mcp add/)).toBeNull()
  })
})

describe('an application that calls from the internet', () => {
  it.each([
    ['https://10.0.0.5', true, 'Cannot reach this internal address.', /an address the internet/],
    ['https://ctem.example.com:8443', false, 'Works only on port 443.', /and only on port 443/],
  ])('cannot reach %s', async (address, internal, line, fix) => {
    show({ address, address_internal: internal, private_ca: [PIN] })
    expect(screen.getByText(line)).toBeVisible()
    expect(screen.queryByText(`This application cannot reach ${address}`)).toBeNull()
    await pick(internetApp)
    expect(screen.getByText(`This application cannot reach ${address}`)).toBeVisible()
    expect(screen.getByText(fix)).toBeVisible()
    // The steps stay, folded; a certificate on this computer would not help.
    const steps = screen.getAllByRole('listitem')
    expect(steps).toHaveLength(3)
    for (const s of steps) {
      expect(within(s).getByRole('button')).toHaveAttribute('aria-expanded', 'false')
    }
    await press('Connect and sign in')
    expect(screen.getByText(/Add custom connector/)).toBeVisible()
    await pick('Claude Code')
    expect(screen.queryByText(`This application cannot reach ${address}`)).toBeNull()
    expect(screen.getByRole('button', { name: /Trust this installation/ })).toBeVisible()
  })

  it('needs a certificate that is trusted everywhere, said only where it is the reason', async () => {
    const line = 'Needs a certificate that browsers trust everywhere.'
    const { unmount } = show({ address: 'https://ctem.example.com', private_ca: [PIN] })
    expect(screen.getByText(line)).toBeVisible()
    await pick(internetApp)
    expect(screen.queryByText(/This application cannot reach/)).toBeNull()
    unmount()
    const inside = show({ address: 'https://10.0.0.5', address_internal: true, private_ca: [PIN] })
    expect(screen.queryByText(line)).toBeNull()
    inside.unmount()
    show({ address: 'https://ctem.example.com', private_ca: null })
    expect(screen.queryByText(line)).toBeNull()
  })

  it('gets the usual steps at an address that may be reachable', async () => {
    show({ address: 'https://ctem.example.com', address_internal: false })
    expect(screen.queryByText('Works only on port 443.')).toBeNull()
    await pick(internetApp)
    expect(screen.queryByText(/This application cannot reach/)).toBeNull()
    expect(screen.getByText(/so it must be reachable from there/)).toBeVisible()
  })
})

describe("the installation's own certificate", () => {
  it('comes first: download, compare, tell the application', async () => {
    show({ address: 'https://ctem.example.internal', private_ca: [PIN] })
    expect(screen.getByRole('link', { name: 'Download the certificate' })).toHaveAttribute(
      'href',
      '/api/v1/sensors/platform-ca'
    )
    expect(screen.getByText(fingerprintGroups(PIN))).toBeVisible()
    expect(fingerprintGroups(PIN)).toMatch(/^3F1A 92C4 7B0E .* 4408$/)
    expect(screen.getByText(/Stop if they differ/)).toBeVisible()
    expect(screen.getByText('Let Claude Code trust it')).toBeVisible()
    expect(screen.getByText(/^export NODE_EXTRA_CA_CERTS=/)).toBeVisible()
    await press('Next')
    expect(screen.getByText(/claude mcp add/)).toBeVisible()
    await pick('Kiro')
    expect(screen.queryByText(/^export /)).toBeNull()
    expect(screen.getByText(/certificates your operating system trusts/)).toBeVisible()
  })

  it('shows both during a change, and no step with a public certificate', () => {
    const { unmount } = show({ private_ca: [PIN, 'ab'.repeat(32)] })
    expect(screen.getAllByText('SHA-256 of the certificate')).toHaveLength(2)
    unmount()
    show({ private_ca: null })
    expect(screen.queryByRole('button', { name: /Trust this installation/ })).toBeNull()
  })

  it('never says how to turn checking off', () => {
    const all = JSON.stringify(APPLICATION_IDS.map((id) => buildSetup(HERE)[id]))
    expect(all).not.toMatch(/insecure|REJECT_UNAUTHORIZED|no-verify/i)
  })
})

describe('an application that does not describe itself', () => {
  it('shows its client id when it is registered, also in the settings of Gemini CLI', async () => {
    const one = (id: string, name: string): McpOrgClient => ({
      id,
      client_id: `octc_${id}`,
      name,
      redirect_uris: [],
      created_at: '2026-01-01T00:00:00Z',
    })
    clients = [one('other', 'Reports'), one('gem', 'gemini cli of the team')]
    show({}, { admin: true })
    await pick('Gemini CLI')
    await press('The sign-in is refused')
    expect(screen.getByText('octc_gem')).toBeVisible()
    expect(screen.getByText(/"clientId": "octc_gem"/)).toBeVisible()
    await pick('Codex')
    await press('The sign-in is refused')
    expect(screen.queryByText('octc_other')).toBeNull()
    expect(screen.getByRole('button', { name: 'Register the application' })).toBeVisible()
  })

  it('tells a member whom to ask, and is not offered for one that does', async () => {
    show({})
    expect(screen.queryByRole('button', { name: 'The sign-in is refused' })).toBeNull()
    await pick('Codex')
    await press('The sign-in is refused')
    expect(
      screen.getByText(/Ask an owner or administrator of Example Ltd to register Codex/)
    ).toBeVisible()
    expect(screen.queryByRole('button', { name: 'Register the application' })).toBeNull()
  })
})

describe('an address without https', () => {
  const plain = { address: 'http://ctem.example.internal', sign_in: 'no_https_address' as const }

  it('tells a member whom to ask, and shows no command', () => {
    show(plain)
    const note = screen.getByTestId('mcp-sign-in-off')
    expect(note).toHaveTextContent('Signing in from AI applications is off here')
    expect(note).toHaveTextContent('Ask an administrator.')
    expect(note).not.toHaveTextContent('http://')
    expect(screen.queryByText(/claude mcp add/)).toBeNull()
    expect(screen.queryByRole('radio')).toBeNull()
  })

  it('tells who reads the settings what to change', () => {
    const { unmount } = show(plain, { admin: true })
    expect(screen.getByTestId('mcp-sign-in-off')).toHaveTextContent(
      'is http://ctem.example.internal. The platform administrator must change it to https.'
    )
    unmount()
    show({ address: '', sign_in: 'no_https_address' }, { admin: true, way: 'own' })
    expect(screen.getByTestId('mcp-sign-in-off')).toHaveTextContent(/must set a public address/)
  })

  it('leaves a job with a key, which works without signing in', () => {
    show(plain, { admin: true, way: 'job' })
    expect(screen.queryByTestId('mcp-sign-in-off')).toBeNull()
    expect(screen.getByTestId('mcp-job-way')).toBeInTheDocument()
  })
})

describe('Test connection', () => {
  const published = async (resource: string) => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => ({ ok: true, json: async () => ({ resource }) }))
    )
    show({ address: 'https://ctem.example.com' })
    await press('Check')
    await press('Test connection')
    await screen.findByText(/The server answers/)
    vi.unstubAllGlobals()
  }

  it('names another published address and opens its entry', async () => {
    await published('https://other.example.com/api/v1/mcp')
    expect(screen.getByText(/accepts only https:\/\/other.example.com\/api\/v1\/mcp/)).toBeVisible()
    await press('See what to do')
    expect(
      screen.getByRole('button', { name: /403, "Cross-origin request refused"/ })
    ).toHaveAttribute('aria-expanded', 'true')
  })

  it('says nothing when it is the same', async () => {
    await published('https://ctem.example.com/api/v1/mcp')
    expect(screen.queryByText(/accepts only/)).toBeNull()
  })
})

describe('it does not connect', () => {
  it('has an entry for the certificate, the internet and the description', async () => {
    show({ private_ca: [PIN] })
    await press('It does not connect?')
    await press(/certificate is not trusted/)
    expect(screen.getByText(/Do the step "Trust this installation's certificate"/)).toBeVisible()
    await press(/desktop or phone cannot reach it/)
    expect(screen.getByText(/It calls from the internet, even when it runs/)).toBeVisible()
    await press(/for an application nobody registered/)
    expect(screen.getByText(/could not read the description/)).toBeVisible()
  })
})

describe('describeInstallation', () => {
  it('names the internal address before the port', () => {
    const at = { address: 'https://10.0.0.5:8443', address_internal: true }
    expect(describeInstallation(at, 'https://page.example').unreachable).toBe('internal')
  })

  it('shows no address where none is set, and leaves the endpoint for a key', () => {
    const none = describeInstallation(
      { address: '', sign_in: 'no_https_address' },
      'https://page.example'
    )
    expect(none.address).toBe('')
    expect(none.endpoint).toBe('https://page.example/api/v1/mcp')
  })
})
