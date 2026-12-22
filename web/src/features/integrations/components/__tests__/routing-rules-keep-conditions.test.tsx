/**
 * Saving routing rules never widens a rule: a condition the person did not
 * change is stored back as it was, whatever wrote it (this dialog or the API).
 * A lost condition makes the rule match more findings and sends their tickets
 * to that rule's project.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const api = vi.hoisted(() => ({ get: vi.fn(), update: vi.fn() }))
vi.mock('@/lib/api/client', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/client')>()),
  get: api.get,
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('@/lib/swr-mutate', () => ({ mutate: vi.fn() }))
vi.mock('../../api/use-integrations-api', () => ({
  useUpdateIntegrationApi: () => ({ trigger: api.update, isMutating: false }),
}))

const { RoutingRulesDialog } = await import('../routing-rules-dialog')

function open(routing: unknown[]) {
  const integration = {
    id: '0b6f3c1e-0000-4000-8000-000000000001',
    name: 'Jira',
    config: { ticketing: { default_project_key: 'SEC', sync_enabled: true, routing } },
  } as never
  render(<RoutingRulesDialog integration={integration} open onOpenChange={() => {}} />)
}

async function save(user: ReturnType<typeof userEvent.setup>) {
  await user.click(screen.getByRole('button', { name: 'Save rules' }))
  await waitFor(() => expect(api.update).toHaveBeenCalledTimes(1))
  return api.update.mock.calls[0][0].config.ticketing
}

beforeEach(() => {
  api.get.mockReset().mockResolvedValue({ kind: 'ticket-routing', suggestions: [] })
  api.update.mockReset().mockResolvedValue({})
})

describe('RoutingRulesDialog keeps every condition', () => {
  it('open and save without a change stores equal rules', async () => {
    const user = userEvent.setup()
    const routing = [
      { project_key: 'PAY', match: { asset_group: ['payments'], severity: ['critical'] } },
      // Written through the API: one value as text, a group name with a comma
      // and capitals, an issue type.
      { project_key: 'OPS', issue_type: 'Bug', match: { asset_group: 'Payments, EU' } },
      { project_key: 'WEB', match: { scope: 'external', tag: ['PCI'] } },
      { project_key: 'SEC' },
    ]
    open(routing)
    const ticketing = await save(user)
    expect(ticketing).toEqual({ default_project_key: 'SEC', sync_enabled: true, routing })
  })

  it('shows the asset group and keeps it when another condition changes', async () => {
    const user = userEvent.setup()
    open([{ project_key: 'PAY', match: { asset_group: ['Payments, EU'], severity: ['critical'] } }])
    expect(screen.getByLabelText('Asset groups')).toHaveValue('Payments, EU')
    await user.type(screen.getByLabelText('Severity'), ', high')
    expect((await save(user)).routing).toEqual([
      {
        project_key: 'PAY',
        match: { asset_group: ['Payments, EU'], severity: ['critical', 'high'] },
      },
    ])
  })

  it('stores an edited asset group, and removes it only when it is emptied', async () => {
    const user = userEvent.setup()
    open([
      { project_key: 'PAY', match: { asset_group: ['payments'] } },
      { project_key: 'OPS', match: { asset_group: ['ops'], severity: ['high'] } },
    ])
    const [first, second] = screen.getAllByLabelText('Asset groups')
    await user.type(first, ', Cards')
    await user.clear(second)
    expect((await save(user)).routing).toEqual([
      { project_key: 'PAY', match: { asset_group: ['payments', 'cards'] } },
      { project_key: 'OPS', match: { severity: ['high'] } },
    ])
  })

  it('carries over a condition and a field it does not know', async () => {
    const user = userEvent.setup()
    // Whatever the server learns next, this dialog must not remove it.
    const rule = {
      project_key: 'PAY',
      note: 'Payments team',
      match: { severity: ['high'], not_shown_here: ['a', 'B'], not_shown_flag: true },
    }
    open([rule, { project_key: 'OPS', match: { not_shown_here: 'c' } }])
    await user.type(screen.getAllByLabelText('Severity')[0], ', low')
    expect((await save(user)).routing).toEqual([
      { ...rule, match: { ...rule.match, severity: ['high', 'low'] } },
      { project_key: 'OPS', match: { not_shown_here: 'c' } },
    ])
  })

  it.each(['severity', 'scope', 'criticality', 'tag', 'asset_group'])(
    'keeps %s as stored, as a list and as text',
    async (condition) => {
      const user = userEvent.setup()
      const routing = [
        { project_key: 'PAY', match: { [condition]: ['One', 'two, three'] } },
        { project_key: 'OPS', match: { [condition]: 'One' } },
      ]
      open(routing)
      expect((await save(user)).routing).toEqual(routing)
    }
  )

  it('keeps the condition with its rule when an earlier rule is removed', async () => {
    const user = userEvent.setup()
    open([
      { project_key: 'OPS', match: { severity: ['low'] } },
      { project_key: 'PAY', match: { asset_group: ['payments'] } },
    ])
    await user.click(screen.getByRole('button', { name: 'Remove rule 1' }))
    expect((await save(user)).routing).toEqual([
      { project_key: 'PAY', match: { asset_group: ['payments'] } },
    ])
  })
})
