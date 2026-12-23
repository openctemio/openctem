/** A new mapping offers the projects of the chosen Jira site, never another's. */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const PROJECTS: Record<string, { id: string; key: string; name: string }[]> = {
  i1: [{ id: '1', key: 'ONE', name: 'First site' }],
  i2: [{ id: '2', key: 'TWO', name: 'Second site' }],
}
const sites = vi.hoisted(() => ({ list: [] as { id: string; name: string }[] }))
const projects = vi.hoisted(() => vi.fn())
vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn() }) }))
vi.mock('@/features/shared/components/rule-suggestions', () => ({ RuleSuggestions: () => null }))
vi.mock('@/features/integrations/api/use-integrations-api', () => ({
  useIntegrationsApi: () => ({
    data: { data: sites.list.map((s) => ({ ...s, provider: 'jira', status: 'connected' })) },
  }),
  useJiraProjectsApi: projects,
}))
vi.mock('../api/use-ticket-mapping-api', () => ({
  invalidateMappings: vi.fn(),
  mappingApi: { create: vi.fn() },
  useIssueTypes: () => ({ data: { issue_types: [] }, isLoading: false }),
  useMappingCatalog: () => ({ data: undefined }),
}))
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}
Element.prototype.hasPointerCapture ??= () => false
Element.prototype.scrollIntoView ??= () => {}

const { CreateMappingDialog } = await import('../components/create-mapping-dialog')

beforeEach(() => {
  sites.list = [
    { id: 'i1', name: 'Jira one' },
    { id: 'i2', name: 'Jira two' },
  ]
  projects.mockReset().mockImplementation((enabled: boolean, id?: string) => ({
    data: enabled ? { projects: PROJECTS[id ?? 'i1'] ?? [] } : undefined,
  }))
})

describe('CreateMappingDialog projects', () => {
  it('offers the projects of the chosen site and clears the project of the other', async () => {
    const user = userEvent.setup()
    render(<CreateMappingDialog open onOpenChange={() => {}} />)
    await user.click(screen.getByLabelText('Project'))
    await user.click(await screen.findByRole('option', { name: 'ONE, First site' }))

    await user.click(screen.getByLabelText('Jira site'))
    await user.click(await screen.findByRole('option', { name: 'Jira two' }))
    expect(screen.getByLabelText('Project')).toHaveTextContent('Pick a project')
    await user.click(screen.getByLabelText('Project'))
    expect(await screen.findByRole('option', { name: 'TWO, Second site' })).toBeInTheDocument()
    expect(screen.queryByRole('option', { name: 'ONE, First site' })).not.toBeInTheDocument()
  })

  it('asks for no projects before a site is known', () => {
    sites.list = []
    render(<CreateMappingDialog open onOpenChange={() => {}} />)
    expect(projects.mock.calls.every(([enabled]) => enabled === false)).toBe(true)
  })

  it('takes a typed key when the projects cannot be listed', async () => {
    const user = userEvent.setup()
    projects.mockReturnValue({ data: undefined })
    render(<CreateMappingDialog open onOpenChange={() => {}} />)
    await user.type(screen.getByLabelText('Project'), 'sec')
    expect(screen.getByLabelText('Project')).toHaveValue('SEC')
  })
})
