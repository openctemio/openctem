import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { saveTenableConnector } from '../api/use-platform-settings'
import { TenableConnectorRow } from '../components/tenable-connector-row'
import { AdminApiError } from '@console/lib/admin-api/client'
import type { TenableConnectorSetting, TenableConnectorState } from '../types'

const state = vi.hoisted(() => ({ data: undefined as unknown, mutate: vi.fn() }))

vi.mock('../api/use-platform-settings', async (orig) => ({
  ...(await orig<typeof import('../api/use-platform-settings')>()),
  useTenableConnector: () => ({
    data: state.data,
    error: undefined,
    isLoading: false,
    mutate: state.mutate,
  }),
  saveTenableConnector: vi.fn(),
}))
vi.mock('../api/use-admin-organizations', () => ({
  useOrganizations: () => ({
    data: {
      data: [
        { id: 'a', name: 'Example Corp', active_members: 12 },
        { id: 'b', name: 'Example Lab', active_members: 2 },
      ],
      total: 2,
    },
  }),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn(), warning: vi.fn() } }))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

const corp = { id: 'a', name: 'Example Corp', status: 'active' }

function setting(
  s: TenableConnectorState,
  patch: Partial<TenableConnectorSetting> = {}
): TenableConnectorSetting {
  return { state: s, organization: null, previous: null, affected: 0, version: 3, ...patch }
}

// The eight states of the row: what it says and the action it offers.
const states: [TenableConnectorState, Partial<TenableConnectorSetting>, string, string][] = [
  ['not_installed', {}, 'No connector has reported to this server yet.', 'Copy install command'],
  ['not_chosen', {}, 'No organization uses it.', 'Choose organization'],
  [
    'previously_used',
    { previous: corp },
    'Example Corp used it before. It is off.',
    'Turn back on',
  ],
  [
    'waiting_connector',
    { organization: corp },
    'Run this command on the server to finish.',
    'Copy command',
  ],
  ['running', { organization: corp }, 'Online', 'Change'],
  ['lost_connection', { organization: corp }, 'Connection lost', 'How to fix'],
  [
    'organization_suspended',
    { organization: { ...corp, status: 'suspended' } },
    'Example Corp is suspended. The connector stops with it.',
    'Change',
  ],
  [
    'organization_deleted',
    { organization: { id: 'a', name: '', status: '' } },
    'The chosen organization no longer exists.',
    'Choose organization',
  ],
]

beforeEach(() => {
  state.data = setting('not_chosen')
  state.mutate.mockReset()
  vi.mocked(saveTenableConnector).mockReset()
})

describe('the platform Tenable.sc connector row', () => {
  it.each(states)('%s: says what it is and offers its action', (s, patch, text, action) => {
    state.data = setting(s, patch)
    render(<TenableConnectorRow canEdit />)
    expect(screen.getByText(text)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: action })).toBeInTheDocument()
  })

  it.each(states)('%s: has no button for someone who is not a platform owner', (s, patch, text) => {
    state.data = setting(s, patch)
    render(<TenableConnectorRow canEdit={false} />)
    expect(screen.getByText(text)).toBeInTheDocument()
    expect(screen.queryByRole('button')).not.toBeInTheDocument()
  })

  it('names the chosen organization with the version it read', async () => {
    vi.mocked(saveTenableConnector).mockResolvedValue(setting('waiting_connector'))
    const user = userEvent.setup()
    render(<TenableConnectorRow canEdit />)
    await user.click(screen.getByRole('button', { name: 'Choose organization' }))
    const dialog = screen.getByRole('dialog')
    const save = within(dialog).getByRole('button', { name: 'Save' })
    expect(save).toBeDisabled()
    expect(within(dialog).getByText(/Only choose an organization you trust/)).toBeInTheDocument()
    await user.click(within(dialog).getByRole('radio', { name: /Example Lab/ }))
    await user.click(save)
    expect(saveTenableConnector).toHaveBeenCalledWith({ organization_id: 'b', version: 3 })
    expect(state.mutate).toHaveBeenCalled()
  })

  // The installer could not pick among several organizations, so nothing is
  // stored yet: the owner must be able to choose here, before it runs again.
  it('names an organization before the connector is installed', async () => {
    state.data = setting('not_installed', { version: 0 })
    vi.mocked(saveTenableConnector).mockResolvedValue(setting('waiting_connector'))
    const user = userEvent.setup()
    render(<TenableConnectorRow canEdit />)
    expect(screen.getByRole('button', { name: 'Copy install command' })).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Choose organization' }))
    const dialog = screen.getByRole('dialog')
    expect(within(dialog).getByRole('button', { name: 'Save' })).toBeDisabled()
    await user.click(within(dialog).getByRole('radio', { name: /Example Lab/ }))
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    expect(saveTenableConnector).toHaveBeenCalledWith({ organization_id: 'b', version: 0 })
  })

  // The server cannot say whether the connector is installed, so the row also
  // names the command for a server without it.
  it('says what to run when the chosen connector is not installed', () => {
    state.data = setting('waiting_connector', { organization: corp, version: 1 })
    render(<TenableConnectorRow canEdit />)
    expect(screen.getByText('./tenable-connector.sh')).toBeInTheDocument()
    expect(
      screen.getByText('Not installed yet? Run ./install.sh --tenable-connector instead.')
    ).toBeInTheDocument()
  })

  it('takes the connector away with "No organization"', async () => {
    state.data = setting('running', { organization: corp })
    vi.mocked(saveTenableConnector).mockResolvedValue(setting('not_chosen'))
    const user = userEvent.setup()
    render(<TenableConnectorRow canEdit />)
    await user.click(screen.getByRole('button', { name: 'Change' }))
    const dialog = screen.getByRole('dialog')
    await user.click(within(dialog).getByRole('radio', { name: 'No organization' }))
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    expect(saveTenableConnector).toHaveBeenCalledWith({ organization_id: null, version: 3 })
  })

  it('offers the previous organization when it is turned back on', async () => {
    state.data = setting('previously_used', { previous: corp })
    vi.mocked(saveTenableConnector).mockResolvedValue(setting('waiting_connector'))
    const user = userEvent.setup()
    render(<TenableConnectorRow canEdit />)
    await user.click(screen.getByRole('button', { name: 'Turn back on' }))
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Save' }))
    expect(saveTenableConnector).toHaveBeenCalledWith({ organization_id: 'a', version: 3 })
  })

  it('shows a refused save in the dialog', async () => {
    vi.mocked(saveTenableConnector).mockRejectedValue(
      new AdminApiError('choose an existing, active organization', 400)
    )
    const user = userEvent.setup()
    render(<TenableConnectorRow canEdit />)
    await user.click(screen.getByRole('button', { name: 'Choose organization' }))
    const dialog = screen.getByRole('dialog')
    await user.click(within(dialog).getByRole('radio', { name: /Example Corp/ }))
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('active organization')
  })
})
