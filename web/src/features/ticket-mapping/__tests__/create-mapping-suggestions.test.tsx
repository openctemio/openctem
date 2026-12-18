/**
 * A new field mapping may start from a project tickets already go to: Use
 * fills the site, the kind and the project; the person picks the issue type,
 * and nothing is created until Create.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const api = vi.hoisted(() => ({ get: vi.fn(), create: vi.fn(), issueTypes: vi.fn() }))
vi.mock('@/lib/api/client', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/client')>()),
  get: api.get,
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn() }) }))
vi.mock('@/features/integrations/api/use-integrations-api', () => ({
  useIntegrationsApi: () => ({
    data: {
      data: [
        { id: 'i1', name: 'Jira one', provider: 'jira', status: 'connected' },
        { id: 'i2', name: 'Jira two', provider: 'jira', status: 'connected' },
      ],
    },
  }),
  useJiraProjectsApi: () => ({ data: { projects: [] } }),
}))
vi.mock('../api/use-ticket-mapping-api', () => ({
  invalidateMappings: vi.fn(),
  mappingApi: { create: api.create },
  useIssueTypes: (site?: string, project?: string) => {
    api.issueTypes(site, project)
    return { data: { issue_types: [] }, isLoading: false }
  },
  useMappingCatalog: () => ({ data: undefined }),
}))
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const { CreateMappingDialog } = await import('../components/create-mapping-dialog')

beforeEach(() => {
  api.get.mockReset()
  api.create.mockReset()
  api.issueTypes.mockReset()
  api.get.mockResolvedValue({
    kind: 'ticket-mapping',
    suggestions: [
      {
        id: 'data.project.i2/PAY',
        source: 'data',
        tighten: false,
        text: 'ticketMapping.routedProject',
        params: { project: 'PAY', integration: 'Jira two' },
        rule: { integration_id: 'i2', kind: 'finding', project_key: 'PAY' },
      },
    ],
  })
})

describe('CreateMappingDialog suggestions', () => {
  it('Use picks the site and the project, and creates nothing', async () => {
    const user = userEvent.setup()
    render(<CreateMappingDialog open onOpenChange={() => {}} />)
    expect(api.get).toHaveBeenCalledWith('/api/v1/rule-suggestions/ticket-mapping')
    await user.click(
      await screen.findByRole('button', {
        name: /^Use: Map the fields of PAY, where a routing rule of Jira two sends tickets/,
      })
    )
    // The issue types of the suggested site and project are read next.
    expect(api.issueTypes).toHaveBeenLastCalledWith('i2', 'PAY')
    expect(api.create).not.toHaveBeenCalled()
  })

  it('a destination named in the link reads no suggestions', () => {
    render(
      <CreateMappingDialog
        open
        onOpenChange={() => {}}
        initial={{ integrationId: 'i1', kind: 'finding', projectKey: 'SEC', issueTypeId: '1' }}
      />
    )
    expect(api.get).not.toHaveBeenCalled()
  })
})
