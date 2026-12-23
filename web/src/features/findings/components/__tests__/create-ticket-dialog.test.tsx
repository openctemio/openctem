/**
 * Create a ticket from a finding: the dialog opens filled in, says where the
 * ticket goes and what is sent, and creates it in one press.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { ApiClientError } from '@/lib/api/error-handler'
import type { TicketOptions } from '../../api/use-ticket-options'

const m = vi.hoisted(() => ({
  options: undefined as unknown,
  error: undefined as unknown,
  picked: vi.fn(),
  create: vi.fn(),
  mutate: vi.fn(),
  retry: vi.fn(),
}))
vi.mock('../../api/use-ticket-options', () => ({
  useTicketOptions: (id: string, open: boolean, pick: unknown) => {
    m.picked(id, open, pick)
    return { data: m.options, error: m.error, isLoading: false, mutate: m.retry }
  },
}))
vi.mock('../../api/use-findings-api', () => ({
  useCreateFindingTicketApi: () => ({ trigger: m.create, isMutating: false }),
}))
vi.mock('@/lib/swr-mutate', () => ({ mutate: m.mutate }))
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}
Element.prototype.hasPointerCapture ??= () => false
Element.prototype.scrollIntoView ??= () => {}

const { CreateTicketDialog } = await import('../create-ticket-dialog')

const PAY = {
  integration_id: 'i1',
  integration_name: 'Main',
  site: 'https://main.example.com',
  project_key: 'PAY',
  types: [
    { id: '1', name: 'Bug' },
    { id: '2', name: 'Finding' },
  ],
  mapped: true,
}
const OPS = {
  integration_id: 'i2',
  integration_name: 'Second',
  site: 'https://second.example.com',
  project_key: 'OPS',
  types: [{ name: 'Task' }],
  mapped: false,
}
function options(over: Partial<TicketOptions> = {}): TicketOptions {
  return {
    tickets: [],
    projects: [PAY, OPS],
    chosen: { integration_id: 'i1', project_key: 'PAY', issue_type_id: '2', issue_type: 'Finding' },
    sends: {
      level: 'summary',
      fields: [
        { name: 'Summary', value: '[high] Exposed panel' },
        { name: 'Assignee', value: '' },
      ],
      left_out: ['Due date'],
    },
    below_policy: false,
    ...over,
  }
}
const show = () => render(<CreateTicketDialog findingId="f1" open onOpenChange={() => {}} />)
const submit = () => screen.getByRole('button', { name: 'Create ticket' })

beforeEach(() => {
  m.options = options()
  m.error = undefined
  m.picked.mockReset()
  m.retry.mockReset()
  m.create.mockReset().mockResolvedValue({
    finding_id: 'f1',
    ticket_key: 'PAY-9',
    ticket_url: 'https://main.example.com/browse/PAY-9',
    linked_at: '',
  })
})

describe('CreateTicketDialog', () => {
  it('opens filled in, shows what is sent, and creates exactly that in one press', async () => {
    const user = userEvent.setup()
    show()
    expect(screen.getByLabelText('Project')).toHaveTextContent('PAY, main.example.com')
    expect(screen.getByLabelText('Issue type')).toHaveTextContent('Finding')
    expect(screen.getByText('Jira receives: Key facts')).toBeInTheDocument()
    expect(screen.getByText('[high] Exposed panel')).toBeInTheDocument()
    expect(screen.getByText('Empty for this finding: Due date')).toBeInTheDocument()
    await user.click(submit())
    expect(m.create).toHaveBeenCalledTimes(1)
    expect(m.create).toHaveBeenCalledWith({
      integration_id: 'i1',
      project_key: 'PAY',
      issue_type_id: '2',
      issue_type: 'Finding',
      confirm_below_threshold: true,
    })
    const link = await screen.findByRole('link', { name: /PAY-9/ })
    expect(link).toHaveAttribute('href', 'https://main.example.com/browse/PAY-9')
    expect(screen.queryByRole('button', { name: 'Create ticket' })).not.toBeInTheDocument()
  })

  it('reads the other destination when another project is chosen', async () => {
    const user = userEvent.setup()
    show()
    await user.click(screen.getByLabelText('Project'))
    await user.click(await screen.findByRole('option', { name: 'OPS, second.example.com' }))
    expect(m.picked).toHaveBeenLastCalledWith('f1', true, {
      integration_id: 'i2',
      project_key: 'OPS',
      issue_type: 'Task',
    })
  })

  it('says full text for a project without a field mapping', () => {
    m.options = options({
      chosen: { integration_id: 'i2', project_key: 'OPS', issue_type: 'Task' },
      sends: { level: 'full', fields: [{ name: 'Summary', value: 'x' }] },
    })
    show()
    expect(screen.getByText('Jira receives: Full text')).toBeInTheDocument()
  })

  it('has one quiet line below the policy, and no second press', async () => {
    const user = userEvent.setup()
    m.options = options({ below_policy: true })
    show()
    expect(screen.getByText('Automations would not create this one. You can.')).toBeInTheDocument()
    await user.click(submit())
    expect(m.create).toHaveBeenCalledTimes(1)
  })

  it('gives the reason of a refusal and no way to create', () => {
    m.options = options({
      refusal: 'pentest_campaign_route_only',
      campaign_id: 'c1',
      projects: [],
      chosen: undefined,
      sends: undefined,
    })
    show()
    expect(
      screen.getByText('The lead of the campaign creates the tickets of a pentest finding.')
    ).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Open the campaign' })).toHaveAttribute(
      'href',
      '/pentest/campaigns/c1'
    )
    expect(screen.queryByRole('button', { name: 'Create ticket' })).not.toBeInTheDocument()
  })

  it('shows a ticket that exists first; another one is a choice', async () => {
    const user = userEvent.setup()
    m.options = options({
      tickets: [{ key: 'PAY-3', url: 'https://main.example.com/browse/PAY-3' }],
    })
    show()
    expect(screen.getByRole('link', { name: /PAY-3/ })).toBeInTheDocument()
    expect(screen.queryByLabelText('Project')).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Create another' }))
    expect(screen.getByLabelText('Project')).toBeInTheDocument()
    expect(submit()).toBeEnabled()
  })

  it('asks for a project when no rule chooses one, and marks the field', async () => {
    const user = userEvent.setup()
    m.options = options({ chosen: undefined, sends: undefined })
    show()
    await user.click(submit())
    expect(m.create).not.toHaveBeenCalled()
    expect(screen.getByLabelText('Project')).toHaveAttribute('aria-invalid', 'true')
    expect(screen.getByText('Choose a project.')).toBeInTheDocument()
  })

  it('stays open with its values when Jira refuses', async () => {
    const user = userEvent.setup()
    m.create.mockRejectedValue(new ApiClientError('Jira refused Severity.', 'BAD_GATEWAY', 502))
    show()
    await user.click(submit())
    expect(await screen.findByRole('alert')).toHaveTextContent('Jira refused Severity.')
    expect(screen.getByLabelText('Project')).toHaveTextContent('PAY')
    expect(submit()).toBeEnabled()
  })

  it('says that a ticket may exist when no answer came', async () => {
    const user = userEvent.setup()
    m.create.mockRejectedValue(new ApiClientError('gateway timeout', 'TIMEOUT', 504))
    show()
    await user.click(submit())
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Jira did not answer in time. The ticket may exist: look in Jira before you try again.'
    )
  })

  it('says what is missing when no tracker is connected or the read fails', () => {
    m.options = options({ projects: [], chosen: undefined, sends: undefined })
    const { unmount } = show()
    expect(screen.getByText('No ticket tracker is connected')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Create ticket' })).not.toBeInTheDocument()
    unmount()
    m.options = undefined
    m.error = new Error('down')
    show()
    expect(screen.getByText('Could not load where this ticket goes.')).toBeInTheDocument()
  })

  it('does not create what it could not show', async () => {
    const user = userEvent.setup()
    show()
    m.error = new Error('down')
    await user.click(screen.getByLabelText('Project'))
    await user.click(await screen.findByRole('option', { name: 'OPS, second.example.com' }))
    // The answer on hand is still the one for PAY.
    expect(screen.getByText('Could not load what Jira receives.')).toBeInTheDocument()
    expect(screen.queryByText('[high] Exposed panel')).not.toBeInTheDocument()
    expect(submit()).toBeDisabled()
    await user.click(screen.getByRole('button', { name: 'Try again' }))
    expect(m.retry).toHaveBeenCalledTimes(1)
  })

  it('waits for the other issue type before it creates', async () => {
    const user = userEvent.setup()
    show()
    await user.click(screen.getByLabelText('Issue type'))
    await user.click(await screen.findByRole('option', { name: 'Bug' }))
    expect(screen.queryByText('[high] Exposed panel')).not.toBeInTheDocument()
    expect(submit()).toBeDisabled()
  })

  it('asks for nothing while it is closed', () => {
    const { rerender } = show()
    rerender(<CreateTicketDialog findingId="f1" open={false} onOpenChange={() => {}} />)
    expect(m.picked).toHaveBeenLastCalledWith('f1', false, undefined)
  })
})
