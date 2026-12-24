/** Configure offers the projects of the connection it was opened on. */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const projects = vi.hoisted(() => vi.fn())
const connection = (id: string, name: string) => ({
  id,
  name,
  category: 'ticketing',
  provider: 'jira',
  status: 'connected',
  auth_type: 'token',
  config: { ticketing: {} },
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
})
const idle = () => ({ trigger: vi.fn(), isMutating: false })
const list = () => ({
  data: { data: [connection('i1', 'Jira one'), connection('i2', 'Jira two')] },
  isLoading: false,
  mutate: vi.fn(),
})
vi.mock('@/features/integrations/api/use-integrations-api', () => ({
  useIntegrationsApi: list,
  useAllIntegrationsApi: list,
  useCreateIntegrationApi: idle,
  useSyncIntegrationApi: idle,
  useUpdateIntegrationApi: idle,
  useTestIntegrationApi: idle,
  useDeleteIntegrationApi: idle,
  useDisconnectIntegrationApi: idle,
  useJiraProjectsApi: projects,
}))
vi.mock('@/features/ticket-mapping/api/use-ticket-mapping-api', () => ({
  useAllMappingProfiles: () => ({ data: [], error: undefined, isLoading: false }),
}))
vi.mock('@/features/integrations/components/issue-type-mapping', () => ({
  IssueTypeMapping: () => null,
}))
// Has its own test and its own request.
vi.mock('@/features/integrations/components/jira-changes-line', () => ({
  JiraChangesSection: () => null,
}))
vi.mock('@/features/integrations/api/use-ticketing-status', () => ({
  useTicketingStatusList: () => ({ data: undefined }),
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

beforeEach(() => projects.mockReset().mockReturnValue({ data: undefined, isLoading: false }))

describe('Configure a ticketing connection', () => {
  it('reads the projects of the second site when it is the one edited', async () => {
    render(<TicketingIntegrationPage />)
    const row = screen.getByText('Jira two').closest('tr') as HTMLElement
    await userEvent.click(within(row).getByRole('button', { name: 'Actions for Jira two' }))
    await userEvent.click(await screen.findByRole('menuitem', { name: 'Configure' }))
    await screen.findByText('Configure Jira two')
    await waitFor(() => expect(projects).toHaveBeenLastCalledWith(true, 'i2'))
    // The project can still be typed when the list is missing.
    expect(screen.getByLabelText('Default project')).toBeEnabled()
  })
})
