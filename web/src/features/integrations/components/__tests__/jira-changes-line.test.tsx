/**
 * The connection's line about changes from Jira: how they arrive, or one
 * sentence with what to do; never "working" while reading fails.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'

import type { ChangesFromJira, TicketSync } from '../../api/use-ticket-sync'

const m = vi.hoisted(() => ({
  data: undefined as TicketSync | undefined,
  error: undefined as Error | undefined,
  save: vi.fn(),
}))

vi.mock('../../api/use-ticket-sync', () => ({
  useTicketSync: () => ({ data: m.data, error: m.error, isLoading: false }),
  setFindingFollowsTicket: m.save,
}))

import { JiraChangesSection } from '../jira-changes-line'
import type { Integration } from '../../types/integration.types'

const integration = { id: 'int-1', name: 'Jira Cloud', provider: 'jira' } as unknown as Integration

function show(on: boolean, c: Partial<ChangesFromJira>) {
  m.data = {
    finding_follows_ticket: on,
    ticket_follows_finding: false,
    ticket_follows_unmapped: false,
    check_result_comments: false,
    changes_from_jira: {
      state: 'on',
      last_read_at: null,
      last_message_at: null,
      last_ignored_message_at: null,
      ...c,
    },
  }
  render(<JiraChangesSection integrations={[integration]} />)
  return screen.getByRole('status').textContent
}

const now = () => new Date().toISOString()

describe('JiraChangesSection', () => {
  beforeEach(() => {
    m.error = undefined
    m.save.mockReset().mockResolvedValue(undefined)
  })

  it('says how often Jira is asked and when it last answered', () => {
    expect(show(true, { via: 'reading', read_every_seconds: 120, last_read_at: now() })).toMatch(
      /^Every 2 minutes\. Jira last answered .+ago\.$/
    )
  })

  it('says that a webhook brings them', () => {
    expect(show(true, { via: 'webhook', read_every_seconds: 900, last_read_at: now() })).toMatch(
      /^By webhook/
    )
  })

  it('names the project it cannot see and what to do', () => {
    expect(
      show(true, { state: 'problem', problem: 'project_not_visible', problem_project: 'PAY' })
    ).toBe('The Jira account cannot see project PAY. Give it Browse Projects.')
  })

  it('has a sentence for every problem', () => {
    for (const problem of [
      'not_connected',
      'no_token',
      'login_refused',
      'no_access',
      'no_project',
      'not_supported',
      'too_many_requests',
      'unreachable',
      'not_applied',
      'late',
    ] as const) {
      const text = show(true, { state: 'problem', problem })
      expect(text).not.toMatch(/ticketingIntegration|Every|last answered/)
      document.body.innerHTML = ''
    }
  })

  it('says that Jira sends changes while the switch is off', () => {
    expect(show(false, { state: 'off', last_ignored_message_at: now() })).toBe(
      'Jira sends changes, but this is off.'
    )
  })

  it('asks before turning on and says that earlier changes are not taken over', async () => {
    show(false, { state: 'off' })
    fireEvent.click(screen.getByRole('switch'))
    expect(m.save).not.toHaveBeenCalled()
    expect(screen.getByText(/moving a ticket in Jira changes the finding's status\./)).toBeTruthy()
    expect(screen.getByText('A closed ticket does not close the finding.')).toBeTruthy()
    expect(screen.getByText('Earlier changes are not taken over.')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Turn on' }))
    await waitFor(() => expect(m.save).toHaveBeenCalledWith('int-1', true))
  })

  it('turns off at once', async () => {
    show(true, { via: 'reading', last_read_at: now() })
    fireEvent.click(screen.getByRole('switch'))
    await waitFor(() => expect(m.save).toHaveBeenCalledWith('int-1', false))
  })

  it('shows nothing without a Jira connection', () => {
    const { container } = render(
      <JiraChangesSection integrations={[{ ...integration, provider: 'linear' } as Integration]} />
    )
    expect(container.textContent).toBe('')
  })

  it('names the switch after its connection', () => {
    show(false, { state: 'off' })
    expect(screen.getByRole('switch', { name: 'Jira Cloud' })).toBeTruthy()
  })

  it('does not claim a state it could not load', () => {
    m.data = undefined
    m.error = new Error('x')
    render(<JiraChangesSection integrations={[integration]} />)
    expect(screen.getByText('Could not load this.')).toBeTruthy()
    expect(screen.queryByRole('switch')).toBeNull()
  })
})
