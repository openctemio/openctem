/**
 * The list says whether a connection works, not only that it was connected
 * once: a login Jira refuses since shows as not working, with the cause.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, within } from '@testing-library/react'

import type { ConnectionStatus, StatusLine } from '@/features/integrations/api/use-ticketing-status'

const m = vi.hoisted(() => ({ status: undefined as unknown }))
const idle = () => ({ trigger: vi.fn(), isMutating: false })
vi.mock('@/features/integrations/api/use-integrations-api', () => ({
  useAllIntegrationsApi: () => ({
    data: {
      data: [
        {
          id: 'i1',
          name: 'Jira one',
          description: 'Main site',
          category: 'ticketing',
          provider: 'jira',
          status: 'connected',
          auth_type: 'token',
          created_at: '2026-01-01T00:00:00Z',
          updated_at: '2026-01-01T00:00:00Z',
        },
      ],
    },
    isLoading: false,
    mutate: vi.fn(),
  }),
  useCreateIntegrationApi: idle,
  useSyncIntegrationApi: idle,
  useUpdateIntegrationApi: idle,
  useTestIntegrationApi: idle,
  useDeleteIntegrationApi: idle,
  useDisconnectIntegrationApi: idle,
  useJiraProjectsApi: () => ({ data: undefined, isLoading: false }),
}))
vi.mock('@/features/integrations/api/use-ticketing-status', () => ({
  useTicketingStatusList: () => ({ data: m.status }),
}))
vi.mock('@/features/ticket-mapping/api/use-ticket-mapping-api', () => ({
  useAllMappingProfiles: () => ({ data: [] }),
}))
vi.mock('@/features/ticket-mapping/components/create-mapping-dialog', () => ({
  CreateMappingDialog: () => null,
}))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => '/settings/integrations/ticketing',
  useSearchParams: () => new URLSearchParams(),
}))
vi.mock('@/features/integrations/components/jira-changes-line', () => ({
  JiraChangesSection: () => null,
}))
vi.mock('@/lib/permissions', () => ({
  Can: ({ children }: { children: React.ReactNode }) => children,
  usePermissions: () => ({ can: () => true, permissions: [], isLoading: false }),
  Permission: { IntegrationsManage: 'integrations:manage' },
}))
vi.mock('@/lib/permissions/can-mutate', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions/can-mutate')>()),
  passesRouteGate: () => true,
}))

const { default: TicketingIntegrationPage } = await import('../page')

function show(state: ConnectionStatus['state'], ...lines: StatusLine[]) {
  m.status = { connections: [{ integration_id: 'i1', state, check_due: false, lines }] }
  render(<TicketingIntegrationPage />)
  return within(screen.getByText('Jira one').closest('tr') as HTMLElement)
}
const attention = () => screen.getByRole('button', { name: /Needs attention/ })

beforeEach(() => {
  m.status = undefined
})

describe('State of a ticketing connection in the list', () => {
  it('says Working when every line is good', () => {
    const row = show('working', { id: 'login', result: 'good', code: 'proven' })
    expect(row.getByText('Working')).toBeInTheDocument()
    expect(row.getByText('Main site')).toBeInTheDocument()
    expect(attention()).toHaveTextContent('0')
  })

  it('says Not working when Jira refuses the login, although it is stored as connected', () => {
    const row = show('not_working', { id: 'login', result: 'problem', code: 'refused_reading' })
    expect(row.getByText('Not working')).toBeInTheDocument()
    expect(row.queryByText('Connected')).not.toBeInTheDocument()
    expect(row.getByText('Jira refuses the login. Update the API token.')).toBeInTheDocument()
    expect(attention()).toHaveTextContent('1')
  })

  it('says Not working when the token cannot be read', () => {
    const row = show('not_working', { id: 'login', result: 'problem', code: 'no_token' })
    expect(row.getByText('Not working')).toBeInTheDocument()
    expect(
      row.getByText('The API token is missing or unreadable. Enter it again.')
    ).toBeInTheDocument()
    expect(attention()).toHaveTextContent('1')
  })

  it.each([
    ['no_answer', 'Not checked yet, Jira did not answer. Will retry.'],
    ['never', 'Not checked yet. Check it now.'],
  ])('says that a login was never checked: %s', (code, text) => {
    const row = show('needs_attention', { id: 'login', result: 'neutral', code })
    expect(row.getByText('Not checked yet')).toBeInTheDocument()
    expect(row.queryByText('Not checked lately')).not.toBeInTheDocument()
    expect(row.getByText(text)).toBeInTheDocument()
    expect(attention()).toHaveTextContent('0')
  })

  it('words a failed test from its code', () => {
    const row = show('not_working', {
      id: 'login',
      result: 'problem',
      code: 'failed',
      status_code: 'INTEGRATION_NO_CREDENTIALS',
    })
    expect(
      row.getByText('This connection has no API token. Add one to use it.')
    ).toBeInTheDocument()
  })

  it.each<[string, StatusLine, string]>([
    [
      'missing rights, one unknown',
      {
        id: 'rights',
        result: 'problem',
        code: 'missing',
        rights: ['create_issues', 'move_issues'],
        more_rights: 1,
      },
      'The Jira account may not create issues, move issues and one more right.',
    ],
    [
      'an unknown right only',
      { id: 'rights', result: 'problem', code: 'missing', more_rights: 1 },
      'The Jira account misses a right in the project.',
    ],
    [
      'reading stopped',
      { id: 'from_jira', result: 'problem', code: 'late' },
      'Jira was not asked for a while. Check that the server is running.',
    ],
    [
      'a refused ticket',
      { id: 'last_problem', result: 'problem', code: 'refused', fields: ['Severity', 'Team'] },
      'Jira refused a ticket because of Severity, Team.',
    ],
    [
      'failed creates',
      { id: 'last_problem', result: 'problem', code: 'waiting' },
      'Tickets could not be created. They are tried again.',
    ],
  ])('names the cause: %s', (_name, line, text) => {
    const row = show('needs_attention', { id: 'login', result: 'good', code: 'proven' }, line)
    expect(row.getByText('Needs attention')).toBeInTheDocument()
    expect(row.getByText(text)).toBeInTheDocument()
    expect(attention()).toHaveTextContent('1')
  })

  it('is neutral about a proof that is only old: no alarm, and no good sign', () => {
    const row = show('needs_attention', { id: 'login', result: 'neutral', code: 'old' })
    expect(row.getByText('Not checked lately')).toBeInTheDocument()
    expect(row.getByText('The login was not proven for a day. Check it now.')).toBeInTheDocument()
    expect(row.queryByText('Working')).not.toBeInTheDocument()
    expect(attention()).toHaveTextContent('0')
  })

  it('opens the page of the connection from its name', () => {
    const row = show('working', { id: 'login', result: 'good', code: 'proven' })
    expect(row.getByRole('link', { name: 'Jira one' })).toHaveAttribute(
      'href',
      '/settings/integrations/ticketing/i1'
    )
  })

  it('does not claim that it works while the state is not known', () => {
    render(<TicketingIntegrationPage />)
    expect(screen.queryByText('Working')).not.toBeInTheDocument()
  })
})
