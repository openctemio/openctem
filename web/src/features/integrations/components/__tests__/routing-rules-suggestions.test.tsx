/**
 * Routing rules start from suggestions for the integration: Use adds the
 * suggested conditions as a new rule, the person picks the project, and
 * nothing is saved until Save rules. The dialog's text is translated.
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

const INTEGRATION = {
  id: '0b6f3c1e-0000-4000-8000-000000000001',
  name: 'Jira',
  config: { ticketing: { default_project_key: 'SEC' } },
} as never

beforeEach(() => {
  api.get.mockReset()
  api.update.mockReset()
  api.update.mockResolvedValue({})
  api.get.mockResolvedValue({
    kind: 'ticket-routing',
    suggestions: [
      {
        id: 'data.scope.external',
        source: 'data',
        tighten: false,
        text: 'ticketRouting.scope.external',
        params: { count: '12' },
        rule: { scope: ['external'] },
      },
    ],
  })
})

describe('RoutingRulesDialog suggestions', () => {
  it('Use adds the conditions as a rule; Save keeps it once a project is set', async () => {
    const user = userEvent.setup()
    render(<RoutingRulesDialog integration={INTEGRATION} open onOpenChange={() => {}} />)
    expect(api.get).toHaveBeenCalledWith(
      '/api/v1/rule-suggestions/ticket-routing?integration_id=0b6f3c1e-0000-4000-8000-000000000001'
    )
    await user.click(
      await screen.findByRole('button', {
        name: 'Use: Tickets for findings on external assets (12 open now) go to the project you pick',
      })
    )
    expect(screen.getByLabelText('Asset scope')).toHaveValue('external')
    expect(api.update).not.toHaveBeenCalled()
    await user.type(screen.getByLabelText('Project key'), 'ext')
    await user.click(screen.getByRole('button', { name: 'Save rules' }))
    await waitFor(() => expect(api.update).toHaveBeenCalledTimes(1))
    expect(api.update.mock.calls[0][0].config.ticketing.routing).toEqual([
      { project_key: 'EXT', match: { scope: ['external'] } },
    ])
  })

  it('shows its text through the catalog', () => {
    render(<RoutingRulesDialog integration={INTEGRATION} open onOpenChange={() => {}} />)
    expect(screen.getByText('Routing rules for Jira')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Add rule' })).toBeInTheDocument()
  })
})
