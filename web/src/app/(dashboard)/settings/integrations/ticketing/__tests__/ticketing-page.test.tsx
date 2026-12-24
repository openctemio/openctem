import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import TicketingIntegrationPage from '../page'
import { ApiClientError } from '@/lib/api/error-handler'

/**
 * Linear and Asana used to be offered here. The API accepted them and nothing
 * ever used them: there is no client for either. These tests pin that the page
 * offers only Jira, and that a Linear/Asana row from before shows up as not
 * supported rather than as an ordinary pending connection.
 */

const mockUseIntegrations = vi.fn()
const mockCreate = vi.fn()
const mockSync = vi.fn()
const mockDelete = vi.fn()
const mockDisconnect = vi.fn()

vi.mock('@/features/integrations/api/use-integrations-api', () => ({
  useIntegrationsApi: () => mockUseIntegrations(),
  useAllIntegrationsApi: () => mockUseIntegrations(),
  useCreateIntegrationApi: () => ({ trigger: mockCreate, isMutating: false }),
  useSyncIntegrationApi: () => ({ trigger: mockSync, isMutating: false }),
  useUpdateIntegrationApi: () => ({ trigger: vi.fn(), isMutating: false }),
  useTestIntegrationApi: () => ({ trigger: vi.fn(), isMutating: false }),
  useDeleteIntegrationApi: () => ({ trigger: mockDelete, isMutating: false }),
  useDisconnectIntegrationApi: () => ({ trigger: mockDisconnect, isMutating: false }),
  useJiraProjectsApi: () => ({ data: undefined, error: undefined, isLoading: false }),
}))
vi.mock('@/features/integrations/components/routing-rules-dialog', () => ({
  RoutingRulesDialog: () => null,
}))
// Has its own test and its own request.
vi.mock('@/features/integrations/components/jira-changes-line', () => ({
  JiraChangesSection: () => null,
}))
vi.mock('swr', async () => {
  const actual = await vi.importActual<typeof import('swr')>('swr')
  return { ...actual, mutate: vi.fn() }
})
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
const perm = vi.hoisted(() => ({ manage: true }))
const nav = vi.hoisted(() => ({ search: '' }))
const createDialog = vi.hoisted(() => vi.fn())
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => '/settings/integrations/ticketing',
  useSearchParams: () => new URLSearchParams(nav.search),
}))
vi.mock('@/lib/permissions', () => ({
  Can: ({ children }: { children: React.ReactNode }) => children,
  usePermissions: () => ({ can: () => perm.manage, permissions: [], isLoading: false }),
  Permission: { IntegrationsManage: 'integrations:manage' },
}))
vi.mock('@/features/ticket-mapping/api/use-ticket-mapping-api', () => ({
  useAllMappingProfiles: () => ({ data: [], error: undefined, isLoading: false }),
}))
vi.mock('@/features/ticket-mapping/components/create-mapping-dialog', () => ({
  CreateMappingDialog: (props: { open: boolean }) => {
    createDialog(props)
    return props.open ? <div data-testid="create-mapping-dialog" /> : null
  },
}))
vi.mock('@/lib/permissions/can-mutate', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions/can-mutate')>()),
  passesRouteGate: () => true,
}))

const row = (over: Record<string, unknown>) => ({
  id: 'i-1',
  name: 'Tracker',
  category: 'ticketing',
  provider: 'jira',
  status: 'pending',
  auth_type: 'token',
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
  ...over,
})

function withRows(rows: unknown[]) {
  mockUseIntegrations.mockReturnValue({
    data: { data: rows },
    error: undefined,
    isLoading: false,
    mutate: vi.fn(),
  })
}

beforeEach(() => {
  vi.clearAllMocks()
  perm.manage = true
  nav.search = ''
})

const INTG = '0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b'
const link = (extra = '') => `?new=1&integration=${INTG}&kind=task&project=SEC&type=10043${extra}`

describe('TicketingIntegrationPage', () => {
  it('words a failed connection from its code and never shows the id or the raw error', () => {
    const id = '99999999-9999-4999-8999-999999999999'
    withRows([
      row({
        id,
        name: 'Jira SEC',
        status: 'error',
        supported: true,
        status_code: 'INTEGRATION_NO_CREDENTIALS',
        status_message: `Connection test failed: integration ${id} has no credentials`,
      }),
      row({
        id: 'old',
        name: 'Old row',
        status: 'error',
        supported: true,
        status_message: `Connection test failed: integration ${id} has no credentials`,
      }),
    ])
    const { container } = render(<TicketingIntegrationPage />)
    expect(
      screen.getByText('This connection has no API token. Add one to use it.')
    ).toBeInTheDocument()
    // An older row without a code: its stored text is not safe, so the generic sentence.
    expect(screen.getByText('Old row could not connect')).toBeInTheDocument()
    expect(container.textContent).not.toContain(id)
  })

  it('shows a Linear row from before as not supported', () => {
    withRows([
      row({ id: 'lin', name: 'Old Linear', provider: 'linear', supported: false }),
      row({ id: 'jira', name: 'Security board', provider: 'jira', supported: true }),
    ])
    render(<TicketingIntegrationPage />)

    expect(screen.getByText('Not supported')).toBeInTheDocument()
    expect(
      screen.getByText(/has no client yet, so this connection does nothing/)
    ).toBeInTheDocument()
    // The Linear row is not presented as pending; the Jira row keeps its real status.
    const linearRow = screen.getByText('Old Linear').closest('tr') as HTMLElement
    expect(within(linearRow).getByText('Not supported')).toBeInTheDocument()
    expect(within(linearRow).queryByText('Pending')).not.toBeInTheDocument()
    const jiraRow = screen.getByText('Security board').closest('tr') as HTMLElement
    expect(within(jiraRow).getByText('Pending')).toBeInTheDocument()
  })

  it('treats an Asana row as not supported even without the API field', () => {
    withRows([row({ id: 'asa', name: 'Old Asana', provider: 'asana' })])
    render(<TicketingIntegrationPage />)

    const asanaRow = screen.getByText('Old Asana').closest('tr') as HTMLElement
    expect(within(asanaRow).getByText('Not supported')).toBeInTheDocument()
    expect(within(asanaRow).queryByText('Pending')).not.toBeInTheDocument()
  })

  it('offers only Jira when connecting, and creates a Jira integration', async () => {
    withRows([])
    mockCreate.mockResolvedValue(row({ status: 'connected' }))
    render(<TicketingIntegrationPage />)

    fireEvent.click(screen.getAllByRole('button', { name: /connect jira/i })[0])
    expect(await screen.findByRole('dialog')).toBeInTheDocument()
    expect(screen.queryByText('Linear')).not.toBeInTheDocument()
    expect(screen.queryByText('Asana')).not.toBeInTheDocument()

    fireEvent.change(screen.getByLabelText('Jira base URL'), {
      target: { value: 'https://acme.atlassian.net' },
    })
    fireEvent.change(screen.getByLabelText('Atlassian account email'), {
      target: { value: 'sec@acme.com' },
    })
    fireEvent.change(screen.getByLabelText('API token'), { target: { value: 'tok' } })
    fireEvent.click(screen.getByRole('button', { name: /^connect$/i }))

    await waitFor(() => expect(mockCreate).toHaveBeenCalledTimes(1))
    expect(mockCreate.mock.calls[0][0]).toMatchObject({ provider: 'jira', category: 'ticketing' })
  })

  // An empty Connect names every missing field under it, in the console's
  // words, instead of the browser's own one-at-a-time bubble (UX-119).
  it('says what is missing under each field when Connect is pressed empty', async () => {
    withRows([])
    render(<TicketingIntegrationPage />)
    fireEvent.click(screen.getAllByRole('button', { name: /connect jira/i })[0])
    const dialog = await screen.findByRole('dialog')
    expect(dialog.querySelector('form')).toHaveAttribute('novalidate')
    await userEvent.clear(screen.getByLabelText('Connection name'))
    fireEvent.click(screen.getByRole('button', { name: /^connect$/i }))

    expect(await screen.findByText('Enter a name for this connection.')).toBeInTheDocument()
    expect(screen.getByText('Enter the Jira address.')).toBeInTheDocument()
    expect(screen.getByText('Enter the email of the Atlassian account.')).toBeInTheDocument()
    expect(screen.getByText('Paste the API token.')).toBeInTheDocument()
    expect(mockCreate).not.toHaveBeenCalled()
  })

  it('Sync now asks first: it creates and updates tickets in the tracker', async () => {
    withRows([row({ id: 'jira', name: 'Security board', status: 'connected', supported: true })])
    mockSync.mockResolvedValue({})
    render(<TicketingIntegrationPage />)
    const jiraRow = screen.getByText('Security board').closest('tr') as HTMLElement
    await userEvent.click(
      within(jiraRow).getByRole('button', { name: 'Actions for Security board' })
    )
    await userEvent.click(await screen.findByRole('menuitem', { name: 'Sync now' }))
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent('Sync "Security board" now?')
    expect(mockSync).not.toHaveBeenCalled()
    fireEvent.click(within(dialog).getByRole('button', { name: 'Sync now' }))
    await waitFor(() => expect(mockSync).toHaveBeenCalledTimes(1))
  })

  it('deleting a connection needs its name', async () => {
    withRows([row({ id: 'jira', name: 'Security board', status: 'connected', supported: true })])
    mockDelete.mockResolvedValue({})
    render(<TicketingIntegrationPage />)
    const jiraRow = screen.getByText('Security board').closest('tr') as HTMLElement
    await userEvent.click(
      within(jiraRow).getByRole('button', { name: 'Actions for Security board' })
    )
    await userEvent.click(await screen.findByRole('menuitem', { name: /Delete/ }))
    const dialog = await screen.findByRole('alertdialog')
    const confirm = within(dialog).getByRole('button', { name: 'Delete connection' })
    expect(confirm).toBeDisabled()
    fireEvent.change(within(dialog).getByRole('textbox'), { target: { value: 'Security board' } })
    fireEvent.click(confirm)
    await waitFor(() => expect(mockDelete).toHaveBeenCalledTimes(1))
  })

  it('a delete refused for issue links offers "Disconnect and keep history"', async () => {
    withRows([row({ id: 'jira', name: 'Security board', status: 'connected', supported: true })])
    mockDelete.mockRejectedValue(
      new ApiClientError('linked', 'INTEGRATION_HAS_TICKET_LINKS', 409, { ticket_links: 7 })
    )
    mockDisconnect.mockResolvedValue({})
    render(<TicketingIntegrationPage />)
    const jiraRow = screen.getByText('Security board').closest('tr') as HTMLElement
    await userEvent.click(
      within(jiraRow).getByRole('button', { name: 'Actions for Security board' })
    )
    await userEvent.click(await screen.findByRole('menuitem', { name: /Delete/ }))
    let dialog = await screen.findByRole('alertdialog')
    fireEvent.change(within(dialog).getByRole('textbox'), { target: { value: 'Security board' } })
    fireEvent.click(within(dialog).getByRole('button', { name: 'Delete connection' }))
    await waitFor(() => expect(mockDelete).toHaveBeenCalledTimes(1))
    dialog = await screen.findByRole('alertdialog', { name: /keep its history/ })
    expect(dialog).toHaveTextContent('still links 7 tracker issues')
    fireEvent.click(within(dialog).getByRole('button', { name: 'Disconnect' }))
    await waitFor(() => expect(mockDisconnect).toHaveBeenCalledTimes(1))
  })

  it('a disconnected connection says its links are kept and no longer offers disconnect', async () => {
    withRows([
      row({
        id: 'jira',
        name: 'Security board',
        status: 'disabled',
        supported: true,
        status_code: 'INTEGRATION_DISCONNECTED_KEEP_HISTORY',
        status_message: 'Disconnected at 2026-12-20T10:00:00Z; issue links kept as history',
      }),
    ])
    render(<TicketingIntegrationPage />)
    const jiraRow = screen.getByText('Security board').closest('tr') as HTMLElement
    await userEvent.click(
      within(jiraRow).getByRole('button', { name: 'Actions for Security board' })
    )
    await screen.findByRole('menuitem', { name: /Delete/ })
    expect(screen.queryByRole('menuitem', { name: /Disconnect and keep history/ })).toBeNull()
  })

  describe('a link from the old mapping list (?new=1)', () => {
    const connected = () =>
      withRows([row({ id: INTG, name: 'Jira SEC', status: 'connected', provider: 'jira' })])

    it('opens the filled create dialog for a Manager', () => {
      connected()
      nav.search = link()
      render(<TicketingIntegrationPage />)
      expect(screen.getByTestId('create-mapping-dialog')).toBeInTheDocument()
      const props = createDialog.mock.calls.at(-1)![0] as {
        initial: { integrationId: string; kind: string; projectKey: string; issueTypeId: string }
      }
      expect(props.initial).toEqual({
        integrationId: INTG,
        kind: 'task',
        projectKey: 'SEC',
        issueTypeId: '10043',
      })
    })

    it('gives a Reader the list and no dialog', () => {
      connected()
      perm.manage = false
      nav.search = link()
      render(<TicketingIntegrationPage />)
      expect(screen.queryByTestId('create-mapping-dialog')).toBeNull()
      expect(screen.getByText('Jira SEC')).toBeInTheDocument()
    })

    it('gives the list and no dialog for a broken value', () => {
      connected()
      for (const bad of [
        `?new=1&integration=nope&kind=task&project=SEC&type=10043`,
        `?new=1&integration=${INTG}&kind=other&project=SEC&type=10043`,
        `?new=1&integration=${INTG}&kind=task&project=%3Cscript%3E&type=10043`,
        `?new=1&integration=${INTG}&kind=task&project=SEC&type=abc`,
      ]) {
        nav.search = bad
        const { unmount } = render(<TicketingIntegrationPage />)
        expect(screen.queryByTestId('create-mapping-dialog')).toBeNull()
        expect(screen.getByText('Jira SEC')).toBeInTheDocument()
        unmount()
      }
    })

    it('opens no dialog without ?new=1', () => {
      connected()
      render(<TicketingIntegrationPage />)
      expect(screen.queryByTestId('create-mapping-dialog')).toBeNull()
    })
  })

  it('names the columns Connection, State, Project and Mapping', () => {
    withRows([row({ name: 'Jira SEC', status: 'connected' })])
    render(<TicketingIntegrationPage />)
    for (const name of ['Connection', 'State', 'Project', 'Mapping']) {
      expect(screen.getAllByText(name).length).toBeGreaterThan(0)
    }
    expect(screen.getByText('None yet')).toBeInTheDocument()
  })

  it('has the Field mapping anchor on the list', () => {
    withRows([row({ name: 'Jira SEC', status: 'connected' })])
    const { container } = render(<TicketingIntegrationPage />)
    expect(container.querySelector('#field-mapping')).not.toBeNull()
    // The figures and the table are two blocks: the stack keeps the gap between them.
    expect(container.querySelector('#field-mapping')).toHaveAttribute('data-slot', 'page-stack')
  })
})
