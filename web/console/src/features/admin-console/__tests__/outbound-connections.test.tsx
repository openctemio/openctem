import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { saveOutboundConnections, testOutboundConnection } from '../api/use-platform-settings'
import { OutboundConnectionsPanel, problemText } from '../components/outbound-connections-panel'
import { adminNav } from '../config/admin-nav'
import type { OutboundConnectionsSettings } from '../types'

vi.mock('../api/use-platform-settings', async (orig) => ({
  ...(await orig<typeof import('../api/use-platform-settings')>()),
  saveOutboundConnections: vi.fn(),
  testOutboundConnection: vi.fn(),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn(), warning: vi.fn() } }))
vi.mock('../components/role-required-notice', () => ({
  RoleRequiredNotice: () => <p>role required</p>,
}))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

const classes = ['source_control', 'ai', 'identity'].map((c) => ({
  class: c,
  route: 'default',
  in_force: '',
  known_services: [],
  probe_url: 'https://example.com/',
  status: { ok_24h: 0, failed_24h: 0 },
}))

const settings: OutboundConnectionsSettings = {
  mode: 'environment',
  in_force_source: 'none',
  proxies: [],
  default: '',
  no_proxy: [],
  proxy_lookup: [],
  ca_bundle: '',
  ca_certs: [],
  classes,
  environment: {},
  stored_invalid: false,
  refresh_seconds: 15,
  max_proxies: 4,
  version: 3,
}

beforeEach(() => {
  vi.mocked(saveOutboundConnections).mockReset().mockResolvedValue(settings)
  vi.mocked(testOutboundConnection).mockReset()
})

async function confirmWithReason(reason: string) {
  await userEvent.click(screen.getByRole('button', { name: 'Save changes' }))
  const dialog = screen.getByRole('alertdialog')
  const buttons = within(dialog).getAllByRole('button')
  await userEvent.type(within(dialog).getByLabelText('Reason'), reason)
  await userEvent.click(buttons[buttons.length - 1])
}

describe('outbound connections', () => {
  it('says which entries of the server NO_PROXY are ignored', () => {
    const warnings = [
      { variable: 'NO_PROXY', entry: '<local>', reason: 'not understood' },
      { variable: 'NO_PROXY', entry: '10.0.0.1-10.0.0.9', reason: 'not understood' },
    ]
    const { rerender } = render(
      <OutboundConnectionsPanel
        settings={{ ...settings, environment_warnings: warnings }}
        canEdit
        onSaved={() => {}}
      />
    )
    expect(
      screen.getByText('Ignored on the server: 2 entries of NO_PROXY not understood')
    ).toBeInTheDocument()
    expect(screen.getByText('<local>, 10.0.0.1-10.0.0.9')).toBeInTheDocument()
    rerender(<OutboundConnectionsPanel settings={settings} canEdit onSaved={() => {}} />)
    expect(screen.queryByText(/not understood/)).not.toBeInTheDocument()
  })

  it('is listed in the console navigation', () => {
    const urls = adminNav.flatMap((g) => g.items.map((i) => i.url))
    expect(urls).toContain('/system/outbound-connections')
  })

  it('saves a proxy with its password, the version and a reason', async () => {
    render(<OutboundConnectionsPanel settings={settings} canEdit onSaved={() => {}} />)
    await userEvent.click(screen.getByLabelText('Through a proxy'))
    await userEvent.type(screen.getByLabelText('Proxy address'), 'http://proxy.example.com:3128')
    await userEvent.type(screen.getByLabelText('User (optional)'), 'svc')
    await userEvent.type(screen.getByLabelText('Password'), 'pw')
    await confirmWithReason('corporate proxy')
    expect(saveOutboundConnections).toHaveBeenCalledWith(
      expect.objectContaining({
        mode: 'console',
        default: 'main',
        proxies: [
          {
            id: 'main',
            url: 'http://proxy.example.com:3128',
            username: 'svc',
            password: 'pw',
            clear_password: undefined,
          },
        ],
        reason: 'corporate proxy',
        version: 3,
      })
    )
  })

  it('never shows a saved password, and asks for it again when the address moves', async () => {
    render(
      <OutboundConnectionsPanel
        settings={{
          ...settings,
          mode: 'console',
          default: 'main',
          proxies: [
            {
              id: 'main',
              url: 'http://proxy.example.com:3128',
              username: 'svc',
              password_set: true,
            },
          ],
        }}
        canEdit
        onSaved={() => {}}
      />
    )
    const pw = screen.getByLabelText('Password') as HTMLInputElement
    expect(pw.value).toBe('')
    expect(pw.placeholder).toBe('Set. Type to replace.')
    expect(screen.queryByText(/Type the password again/)).toBeNull()
    await userEvent.type(screen.getByLabelText('Proxy address'), '0')
    expect(screen.getByText(/Type the password again/)).toBeInTheDocument()
    await userEvent.type(pw, 'new')
    expect(screen.queryByText(/Type the password again/)).toBeNull()
  })

  it('tests a type and names the fix', async () => {
    vi.mocked(testOutboundConnection).mockResolvedValue({
      result: 'proxy_auth',
      route: 'http://proxy.example.com:3128',
      elapsed_ms: 12,
    })
    render(<OutboundConnectionsPanel settings={settings} canEdit onSaved={() => {}} />)
    const tests = screen.getAllByRole('button', { name: 'Test' })
    await userEvent.click(tests[1])
    expect(testOutboundConnection).toHaveBeenCalledWith({ class: 'ai', draft: undefined })
    expect(await screen.findByTestId('outbound-result-ai')).toHaveTextContent(
      'Check the user name and password'
    )
  })

  it('hides editing from an administrator without the network permission', () => {
    render(<OutboundConnectionsPanel settings={settings} canEdit={false} onSaved={() => {}} />)
    expect(screen.queryByRole('button', { name: 'Test' })).toBeNull()
    expect(screen.getByText('role required')).toBeInTheDocument()
  })

  it('has words for every problem', () => {
    const t = (_k: string, d: string) => d
    for (const p of ['dns', 'lookup_not_allowed', 'tls_untrusted', 'proxy_refused'] as const) {
      expect(problemText(p, t as never)).not.toBe('The request failed.')
    }
  })

  it('says which proxy decides by name, and names a Windows sign-in', () => {
    render(
      <OutboundConnectionsPanel
        settings={{
          ...settings,
          mode: 'console',
          default: 'main',
          proxies: [
            {
              id: 'main',
              url: 'http://proxy.example.com:3128',
              password_set: false,
              decides_by_name: true,
            },
          ],
        }}
        canEdit
        onSaved={() => {}}
      />
    )
    expect(screen.getByText('This proxy decides by name.')).toBeInTheDocument()
    expect(problemText('proxy_auth_windows', (_key, fallback) => String(fallback))).toContain(
      'NTLM'
    )
  })
})

describe('a saved proxy that cannot be used', () => {
  const held: OutboundConnectionsSettings = {
    ...settings,
    mode: 'console',
    default: 'main',
    proxies: [
      {
        id: 'main',
        url: 'http://proxy.example.com:3128',
        username: 'svc',
        password_set: false,
      },
    ],
    state: 'passwords_unreadable',
    held_classes: ['ai', 'source_control'],
  }

  it('says what is on hold and marks the password as needed', async () => {
    render(<OutboundConnectionsPanel settings={held} canEdit onSaved={() => {}} />)
    const banner = screen.getByTestId('outbound-held')
    expect(banner).toHaveTextContent('Outbound connections are on hold')
    expect(banner).toHaveTextContent('Affected: AI providers, Code hosting')
    // A held type has no route: its status row must not read as a direct connection.
    const rows = within(screen.getByTestId('outbound-status')).getAllByRole('listitem')
    expect(within(rows[0]).getByText('On hold')).toBeInTheDocument()
    expect(within(rows[0]).queryByText('Directly')).toBeNull()
    expect(within(rows[2]).getByText('Directly')).toBeInTheDocument()
    const pw = screen.getByLabelText('Password')
    expect(pw).toBeRequired()
    expect(pw).toHaveAttribute('aria-invalid', 'true')
    await userEvent.click(within(banner).getByRole('button', { name: 'Enter password' }))
    expect(pw).toHaveFocus()
    await userEvent.type(pw, 'again')
    expect(pw).not.toHaveAttribute('aria-invalid', 'true')
  })

  it('goes back to the server settings with a reason', async () => {
    render(<OutboundConnectionsPanel settings={held} canEdit onSaved={() => {}} />)
    await userEvent.click(screen.getByRole('button', { name: 'Use the server settings' }))
    const dialog = screen.getByRole('alertdialog')
    const buttons = within(dialog).getAllByRole('button')
    await userEvent.type(within(dialog).getByLabelText('Reason'), 'key changed')
    await userEvent.click(buttons[buttons.length - 1])
    expect(saveOutboundConnections).toHaveBeenCalledWith(
      expect.objectContaining({ mode: 'environment', reason: 'key changed', version: 3 })
    )
  })

  it('has no buttons for a person who cannot change it, and nothing when usable', () => {
    const { rerender } = render(
      <OutboundConnectionsPanel settings={held} canEdit={false} onSaved={() => {}} />
    )
    expect(screen.getByTestId('outbound-held')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Enter password' })).toBeNull()
    rerender(
      <OutboundConnectionsPanel
        settings={{ ...settings, state: 'ok', held_classes: [] }}
        canEdit
        onSaved={() => {}}
      />
    )
    expect(screen.queryByTestId('outbound-held')).toBeNull()
  })
})
