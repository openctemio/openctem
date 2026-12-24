/**
 * One page per connection says whether it works, line by line
 * (server/docs/specs/ticketing-connection-page.md).
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { act, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import en from '@/lib/i18n/dictionaries/en/ticketingIntegration.json'
import type {
  ConnectionStatus,
  StatusLine,
  StatusLineId,
} from '@/features/integrations/api/use-ticketing-status'

const m = vi.hoisted(() => ({
  status: undefined as unknown,
  error: undefined as unknown,
  manage: true,
  test: vi.fn(),
  reload: vi.fn(),
  setFollows: vi.fn(),
  update: vi.fn(),
  validating: false,
  toastError: vi.fn(),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: m.toastError } }))
const idle = () => ({ trigger: vi.fn(), isMutating: false })

vi.mock('@/features/integrations/api/use-integrations-api', () => ({
  useIntegrationApi: () => ({
    data: m.error
      ? undefined
      : {
          id: 'i1',
          name: 'Jira one',
          category: 'ticketing',
          provider: 'jira',
          status: 'connected',
          auth_type: 'token',
          base_url: 'https://jira.example.com',
          config: { ticketing: { project_key: 'SEC' } },
          created_at: '2026-01-01T00:00:00Z',
          updated_at: '2026-01-01T00:00:00Z',
        },
    error: m.error,
    isLoading: false,
    mutate: m.reload,
  }),
  useTestIntegrationApi: () => ({ trigger: m.test, isMutating: false }),
  useSyncIntegrationApi: idle,
  useUpdateIntegrationApi: () => ({ trigger: m.update, isMutating: false }),
  useDeleteIntegrationApi: idle,
  useDisconnectIntegrationApi: idle,
  useJiraProjectsApi: () => ({ data: undefined, isLoading: false }),
}))
vi.mock('@/features/integrations/api/use-ticketing-status', () => ({
  useTicketingStatus: () => ({
    data: m.error ? undefined : m.status,
    error: m.error,
    isLoading: false,
    isValidating: m.validating,
    mutate: m.reload,
  }),
}))
vi.mock('@/features/integrations/api/use-ticket-sync', () => ({
  useTicketSync: () => ({ data: undefined, isLoading: true }),
  setFindingFollowsTicket: m.setFollows,
}))
vi.mock('@/components/layout', () => ({
  Main: ({ children }: { children: React.ReactNode }) => <main>{children}</main>,
  useBreadcrumbTitle: () => {},
}))
vi.mock('@/lib/permissions', () => ({
  Can: ({ children }: { children: React.ReactNode }) => (m.manage ? children : null),
  usePermissions: () => ({
    can: () => m.manage,
    permissions: m.manage ? ['integrations:manage'] : [],
    isLoading: false,
  }),
  Permission: { IntegrationsManage: 'integrations:manage' },
}))
vi.mock('@/lib/permissions/can-mutate', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions/can-mutate')>()),
  passesRouteGate: () => m.manage,
  useCanMutate: () => m.manage,
}))

const { TicketingConnectionPage } = await import('../ticketing-connection-page')

const ago = (minutes: number) => new Date(Date.now() - minutes * 60_000).toISOString()

const GOOD: Record<StatusLineId, StatusLine> = {
  login: { id: 'login', result: 'good', code: 'proven', at: ago(5) },
  rights: { id: 'rights', result: 'good', code: 'all', at: ago(5) },
  to_jira: { id: 'to_jira', result: 'good', code: 'on' },
  from_jira: {
    id: 'from_jira',
    result: 'good',
    code: 'reading',
    at: ago(2),
    every_seconds: 120,
  },
  last_ticket: {
    id: 'last_ticket',
    result: 'good',
    code: 'created',
    at: ago(60),
    ticket_key: 'SEC-1',
    ticket_url: 'https://jira.example.com/browse/SEC-1',
  },
  last_problem: { id: 'last_problem', result: 'neutral', code: 'none' },
}
const NAMES = [
  'Login',
  'Rights in the default project',
  'Finding moves, ticket follows',
  'Ticket moves, finding follows',
  'Last ticket',
  'Last problem',
]

function status(over: Partial<ConnectionStatus> = {}, ...lines: StatusLine[]): ConnectionStatus {
  return {
    integration_id: 'i1',
    state: 'working',
    check_due: false,
    lines: Object.values(GOOD).map((l) => lines.find((x) => x.id === l.id) ?? l),
    projects: [],
    ...over,
  }
}
function show(s: ConnectionStatus, id = 'i1') {
  m.status = s
  return render(<TicketingConnectionPage id={id} />)
}
const line = (name: string) => within(screen.getByRole('listitem', { name }))
const buttons = (name: string) => line(name).queryAllByRole('button')

beforeEach(() => {
  vi.clearAllMocks()
  m.manage = true
  m.error = undefined
  m.validating = false
  m.test.mockResolvedValue({ status: 'connected' })
  m.reload.mockResolvedValue(undefined)
})

describe('the lines (R1)', () => {
  it('shows the six lines in their order, all good without a button', () => {
    show(status())
    const list = screen.getByRole('list', { name: 'Does it work?' })
    expect(
      within(list)
        .getAllByRole('listitem')
        .map((l) => l.getAttribute('aria-label'))
    ).toEqual(NAMES)
    expect(within(list).queryAllByRole('button')).toEqual([])
    expect(screen.getByText('Working')).toBeInTheDocument()
    expect(line('Login').getByRole('img')).toHaveAccessibleName('Good')
    expect(line('Last ticket').getByRole('link', { name: /SEC-1/ })).toHaveAttribute(
      'href',
      'https://jira.example.com/browse/SEC-1'
    )
  })

  it('has no good sign behind a refused login, and offers the token', () => {
    const after = (id: StatusLineId): StatusLine => ({ id, result: 'waiting', code: 'after_login' })
    show(
      status(
        { state: 'not_working' },
        {
          id: 'login',
          result: 'problem',
          code: 'failed',
          status_code: 'INTEGRATION_AUTH_FAILED',
          at: ago(5),
        },
        after('rights'),
        after('to_jira'),
        after('from_jira')
      )
    )
    expect(screen.getByText('Not working')).toBeInTheDocument()
    expect(line('Login').getByRole('button', { name: 'Update API token' })).toBeInTheDocument()
    for (const name of NAMES.slice(1, 4)) {
      expect(line(name).getByText('Not checked, the login comes first.')).toBeInTheDocument()
      expect(line(name).getByRole('img')).toHaveAccessibleName('Not checked')
      expect(buttons(name)).toEqual([])
    }
  })

  it('names a missing right, and never calls an unknown one good', () => {
    show(
      status(
        { state: 'needs_attention' },
        {
          id: 'rights',
          result: 'problem',
          code: 'missing',
          rights: ['move_issues'],
          more_rights: 1,
        }
      )
    )
    expect(
      line('Rights in the default project').getByText(/move issues and one more right/)
    ).toBeInTheDocument()
    expect(
      line('Rights in the default project').getByText(
        'Ask a Jira administrator to give this account the rights.'
      )
    ).toBeInTheDocument()
    expect(buttons('Rights in the default project')).toEqual([])
    expect(line('Rights in the default project').getByRole('img')).toHaveAccessibleName('Problem')
    expect(screen.getByText('Needs attention')).toBeInTheDocument()
  })

  it('says who can give one missing right', () => {
    show(
      status(
        { state: 'needs_attention' },
        { id: 'rights', result: 'problem', code: 'missing', rights: ['create_issues'] }
      )
    )
    const l = line('Rights in the default project')
    expect(l.getByText('The Jira account may not create issues.')).toBeInTheDocument()
    expect(
      l.getByText('Ask a Jira administrator to give this account the right.')
    ).toBeInTheDocument()
  })

  it.each([
    [{ id: 'rights', result: 'neutral', code: 'no_project' }, 'Choose project'],
    [{ id: 'to_jira', result: 'off', code: 'off' }, 'Change'],
    [{ id: 'from_jira', result: 'off', code: 'off' }, 'Turn on'],
    [{ id: 'from_jira', result: 'neutral', code: 'off_ignored', at: ago(3) }, 'Turn on'],
    [{ id: 'from_jira', result: 'problem', code: 'not_supported' }, 'Set up webhook'],
    [{ id: 'from_jira', result: 'problem', code: 'no_project' }, 'Choose project'],
  ] as [StatusLine, string][])('%o has one button: %s', (l, label) => {
    show(status({ state: 'needs_attention' }, l))
    const name = NAMES[Object.keys(GOOD).indexOf(l.id)]
    expect(buttons(name).map((b) => b.textContent)).toEqual([label])
  })

  it('says how changes arrive and when Jira last answered', () => {
    show(status())
    expect(
      line('Ticket moves, finding follows').getByText(/Every 2 minutes\. Jira last answered/)
    ).toBeInTheDocument()
  })

  it('names the refused field and opens the one mapping that made the ticket', () => {
    show(
      status(
        {
          state: 'needs_attention',
          projects: [
            {
              project_key: 'SEC',
              mapping_id: 'm1',
              kind: 'finding',
              issue_type: 'Bug',
              version: 3,
              log_only: false,
              level: 'summary',
            },
          ],
        },
        {
          id: 'last_problem',
          result: 'problem',
          code: 'refused',
          at: ago(4),
          kind: 'finding',
          issue_type: 'Bug',
          fields: ['Severity'],
          waiting: 3,
        }
      )
    )
    const l = line('Last problem')
    expect(l.getByText(/Jira refused a ticket because of Severity\./)).toBeInTheDocument()
    expect(l.getByText(/Bug/)).toBeInTheDocument()
    expect(l.getByText(/3 findings wait/)).toBeInTheDocument()
    expect(l.getByRole('link', { name: 'Open mapping' })).toHaveAttribute(
      'href',
      '/settings/integrations/ticketing/mappings/m1'
    )
  })

  it('counts a solved problem no more, and says when the type has no known name', () => {
    show(
      status(
        {},
        {
          id: 'last_problem',
          result: 'neutral',
          code: 'solved',
          at: ago(90),
          kind: 'finding',
          issue_type: '10043',
          fields: ['Severity'],
        }
      )
    )
    const l = line('Last problem')
    expect(l.getByText(/Solved/)).toBeInTheDocument()
    expect(l.queryByText(/10043/)).toBeNull()
    expect(l.getByText('The name of the issue type is not known.')).toBeInTheDocument()
    expect(l.queryByRole('link')).toBeNull()
  })

  it('has no ticket yet', () => {
    show(status({}, { id: 'last_ticket', result: 'neutral', code: 'none' }))
    expect(line('Last ticket').getByText('None yet')).toBeInTheDocument()
    expect(line('Last ticket').getByRole('img')).toHaveAccessibleName('Nothing yet')
  })
})

describe('the sign of a line', () => {
  const sign = (name: string) => line(name).getByRole('img').getAttribute('data-health')

  it('has a question mark only for what is not known', () => {
    show(
      status(
        { state: 'needs_attention' },
        { id: 'rights', result: 'neutral', code: 'old' },
        { id: 'to_jira', result: 'waiting', code: 'after_login' },
        { id: 'from_jira', result: 'neutral', code: 'off_ignored', at: ago(3) },
        { id: 'last_ticket', result: 'neutral', code: 'none' }
      )
    )
    expect(NAMES.slice(1).map(sign)).toEqual(['unknown', 'unknown', 'off', 'off', 'off'])
  })

  it('is neutral for a solved problem', () => {
    show(
      status(
        {},
        {
          id: 'last_problem',
          result: 'neutral',
          code: 'solved',
          kind: 'finding',
          issue_type: 'Bug',
          fields: ['Severity'],
        }
      )
    )
    expect(sign('Last problem')).toBe('off')
  })
})

describe('the button of a login without a usable token', () => {
  it.each([
    ['INTEGRATION_NO_CREDENTIALS', 'Add API token'],
    ['INTEGRATION_CREDENTIALS_UNREADABLE', 'Enter API token'],
    ['INTEGRATION_AUTH_FAILED', 'Update API token'],
  ])('%s: %s', (status_code, label) => {
    show(
      status(
        { state: 'not_working' },
        { id: 'login', result: 'problem', code: 'failed', status_code }
      )
    )
    expect(buttons('Login').map((b) => b.textContent)).toEqual([label])
  })
})

describe('Check now (R5, R10)', () => {
  it('is busy while it runs, and a second press does nothing', async () => {
    let done: (v: unknown) => void = () => {}
    m.test.mockReturnValue(new Promise((r) => (done = r)))
    show(status())
    expect(m.test).not.toHaveBeenCalled()
    const button = screen.getByRole('button', { name: 'Check now' })
    await userEvent.click(button)
    expect(screen.getByRole('button', { name: 'Checking…' })).toBeDisabled()
    expect(screen.getAllByRole('listitem').length).toBeGreaterThanOrEqual(6)
    await userEvent.click(screen.getByRole('button', { name: 'Checking…' }))
    expect(m.test).toHaveBeenCalledTimes(1)
    await act(async () => done({ status: 'connected' }))
    expect(await screen.findByRole('button', { name: 'Check now' })).toBeEnabled()
    expect(m.reload).toHaveBeenCalled()
  })

  const old: StatusLine = { id: 'login', result: 'neutral', code: 'old', at: ago(25 * 60) }

  it('checks once by itself when the proof is old, and not again when it fails', async () => {
    m.test.mockResolvedValue({ status: 'error', status_code: 'INTEGRATION_AUTH_FAILED' })
    const { rerender } = show(status({ state: 'needs_attention', check_due: true }, old), 'fails')
    await waitFor(() => expect(m.test).toHaveBeenCalledTimes(1))
    m.status = status({ state: 'needs_attention', check_due: true }, old)
    rerender(<TicketingConnectionPage id="fails" />)
    await waitFor(() => expect(screen.getByRole('button', { name: 'Check now' })).toBeEnabled())
    expect(m.test).toHaveBeenCalledTimes(1)
  })

  it('does not start again on going away and back, although nothing was stored', async () => {
    m.test.mockRejectedValue(new Error('network'))
    const due = status({ state: 'needs_attention', check_due: true }, old)
    const first = show(due, 'back')
    await waitFor(() => expect(m.toastError).toHaveBeenCalledTimes(1))
    first.unmount()
    const second = show(due, 'back')
    expect(await screen.findByRole('button', { name: 'Check now' })).toBeEnabled()
    second.unmount()
    show(due, 'back')
    expect(m.test).toHaveBeenCalledTimes(1)
  })

  it('waits for the stored state before it decides: somebody else may have checked', async () => {
    m.validating = true
    const { rerender } = show(
      status({ state: 'needs_attention', check_due: true }, old),
      'elsewhere'
    )
    expect(m.test).not.toHaveBeenCalled()
    m.validating = false
    m.status = status()
    rerender(<TicketingConnectionPage id="elsewhere" />)
    expect(await screen.findByText('Working')).toBeInTheDocument()
    expect(m.test).not.toHaveBeenCalled()
  })

  it('leaves a login that Jira did not answer to the platform', () => {
    show(
      status(
        { state: 'needs_attention', check_due: true },
        {
          id: 'login',
          result: 'neutral',
          code: 'no_answer',
          status_code: 'INTEGRATION_UNREACHABLE',
        }
      )
    )
    expect(line('Login').getByText(/Jira did not answer/)).toBeInTheDocument()
    expect(m.test).not.toHaveBeenCalled()
  })

  it('never checks for a reader, who sees when the login was last proven', () => {
    m.manage = false
    show(status({ state: 'needs_attention', check_due: true }, old), 'reader')
    expect(m.test).not.toHaveBeenCalled()
    expect(m.toastError).not.toHaveBeenCalled()
    expect(screen.queryByRole('alert')).toBeNull()
    expect(line('Login').getByText(/Last proven/)).toBeInTheDocument()
  })
})

describe('a reader (R7)', () => {
  it('sees every line, no button, and who can change it', () => {
    m.manage = false
    show(
      status(
        { state: 'needs_attention' },
        { id: 'from_jira', result: 'off', code: 'off' },
        { id: 'last_ticket', result: 'good', code: 'created', at: ago(60) }
      )
    )
    expect(NAMES.map((n) => line(n) && n)).toEqual(NAMES)
    expect(screen.queryAllByRole('button')).toEqual([])
    expect(screen.getByText(/People who manage integrations can change this/)).toBeInTheDocument()
    expect(line('Last ticket').queryByRole('link')).toBeNull()
  })
})

describe('the token', () => {
  it('says under each field what is missing or wrong, and sends nothing', async () => {
    show(
      status(
        { state: 'not_working' },
        { id: 'login', result: 'problem', code: 'failed', status_code: 'INTEGRATION_AUTH_FAILED' }
      )
    )
    await userEvent.click(line('Login').getByRole('button', { name: 'Update API token' }))
    const dialog = within(await screen.findByRole('dialog'))
    const save = dialog.getByRole('button', { name: 'Save and test' })
    await userEvent.click(save)
    expect(dialog.getByLabelText('Atlassian account email')).toHaveAccessibleDescription(
      en['ticketingIntegration.connect.emailRequired']
    )
    expect(dialog.getByLabelText('API token')).toHaveAccessibleDescription(
      en['ticketingIntegration.connect.tokenRequired']
    )
    await userEvent.type(dialog.getByLabelText('Atlassian account email'), 'nobody')
    await userEvent.type(dialog.getByLabelText('API token'), 'x')
    await userEvent.click(save)
    expect(dialog.getByLabelText('Atlassian account email')).toHaveAccessibleDescription(
      en['ticketingIntegration.connect.emailInvalid']
    )
    expect(m.update).not.toHaveBeenCalled()
    await userEvent.type(dialog.getByLabelText('Atlassian account email'), '@example.com')
    await userEvent.click(save)
    await waitFor(() => expect(m.update).toHaveBeenCalledTimes(1))
  })
})

describe('changes from Jira', () => {
  it('asks before it turns them on, then reads the state again', async () => {
    m.setFollows.mockResolvedValue({})
    show(status({}, { id: 'from_jira', result: 'off', code: 'off' }))
    await userEvent.click(line(NAMES[3]).getByRole('button', { name: 'Turn on' }))
    expect(m.setFollows).not.toHaveBeenCalled()
    const dialog = await screen.findByRole('alertdialog')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Turn on' }))
    await waitFor(() => expect(m.setFollows).toHaveBeenCalledWith('i1', true))
    await waitFor(() => expect(m.reload).toHaveBeenCalled())
  })
})

describe('projects (R8)', () => {
  it('says what Jira receives in each project, and whether it has a mapping', () => {
    show(
      status({
        projects: [
          { project_key: 'APP', version: 0, log_only: false, level: 'full' },
          {
            project_key: 'SEC',
            mapping_id: 'm1',
            kind: 'finding',
            issue_type: '10043',
            version: 3,
            log_only: false,
            level: 'title_only',
          },
        ],
      })
    )
    const list = within(screen.getByRole('list', { name: 'What Jira receives' }))
    const app = within(list.getByRole('listitem', { name: 'APP' }))
    expect(app.getByText(/Full text/)).toBeInTheDocument()
    expect(app.getByText(/No field mapping/)).toBeInTheDocument()
    const sec = within(list.getByRole('listitem', { name: 'SEC' }))
    expect(sec.getByText(/Title only/)).toBeInTheDocument()
    expect(sec.getByText(/Findings, version 3 in use/)).toBeInTheDocument()
    expect(sec.queryByText(/10043/)).toBeNull()
    expect(sec.getByText('The name of the issue type is not known.')).toBeInTheDocument()
    expect(app.queryByText(/issue type/)).toBeNull()
    expect(sec.getByRole('link', { name: 'Open mapping' })).toHaveAttribute(
      'href',
      '/settings/integrations/ticketing/mappings/m1'
    )
  })
})

describe('an unknown connection', () => {
  it('shows the failure, no lines and no check', () => {
    m.error = Object.assign(new Error('not found'), { status: 404 })
    render(<TicketingConnectionPage id="other" />)
    expect(screen.getByRole('alert')).toBeInTheDocument()
    expect(screen.queryByRole('list', { name: 'Does it work?' })).toBeNull()
    expect(m.test).not.toHaveBeenCalled()
  })
})
