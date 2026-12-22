/**
 * What OpenCTEM writes to a connection's tickets: one switch for moves, one
 * for check results. A connection from before, where projects without a
 * mapping behave differently, says so in one line with one press to end it.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import type { TicketSync } from '../../api/use-ticket-sync'

const m = vi.hoisted(() => ({
  data: undefined as unknown,
  error: undefined as unknown,
  save: vi.fn(),
}))
vi.mock('../../api/use-ticket-sync', () => ({
  useTicketSync: () => ({ data: m.data, error: m.error, isLoading: false }),
  setTicketSync: m.save,
}))

const { TicketChangesDialog, TicketsDoNotFollowNote } = await import('../ticket-changes-dialog')
const integration = { id: 'i1', name: 'Jira one', provider: 'jira' } as never

function sync(over: Partial<TicketSync>) {
  m.data = {
    finding_follows_ticket: false,
    ticket_follows_finding: false,
    ticket_follows_unmapped: false,
    check_result_comments: false,
    ...over,
  }
}
const show = () =>
  render(<TicketChangesDialog integration={integration} open onOpenChange={() => {}} />)
const moves = () => screen.getByRole('switch', { name: 'Finding moves, ticket follows' })
const comments = () => screen.getByRole('switch', { name: 'Post check results as comments' })

beforeEach(() => {
  m.error = undefined
  m.save.mockReset().mockResolvedValue(undefined)
})

describe('TicketChangesDialog', () => {
  it('shows the stored values, and each switch saves only itself', async () => {
    const user = userEvent.setup()
    sync({ check_result_comments: true })
    show()
    expect(moves()).not.toBeChecked()
    expect(comments()).toBeChecked()
    await user.click(moves())
    await waitFor(() =>
      expect(m.save).toHaveBeenLastCalledWith('i1', { ticket_follows_finding: true })
    )
    await user.click(comments())
    await waitFor(() =>
      expect(m.save).toHaveBeenLastCalledWith('i1', { check_result_comments: false })
    )
  })

  it.each([
    [true, true],
    [false, false],
    [false, true],
  ])('has no second line when moves are %s and unmapped %s', (follows, unmapped) => {
    sync({ ticket_follows_finding: follows, ticket_follows_unmapped: unmapped })
    show()
    expect(screen.queryByRole('button', { name: 'Same everywhere' })).not.toBeInTheDocument()
    expect(screen.getAllByRole('switch')).toHaveLength(2)
  })

  it('says that projects without a mapping stay still, and one press ends it', async () => {
    const user = userEvent.setup()
    sync({ ticket_follows_finding: true })
    show()
    expect(
      screen.getByText('In projects without a field mapping, tickets stay where they are.')
    ).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Same everywhere' }))
    await waitFor(() =>
      expect(m.save).toHaveBeenCalledWith('i1', { ticket_follows_unmapped: true })
    )
  })

  it('shows no switch when the values cannot be read', () => {
    m.data = undefined
    m.error = new Error('down')
    show()
    expect(screen.queryByRole('switch')).not.toBeInTheDocument()
    expect(screen.getByText('Could not load this.')).toBeInTheDocument()
  })
})

describe('TicketsDoNotFollowNote', () => {
  it('says on the mapping that nothing moves while the switch is off', () => {
    sync({})
    render(<TicketsDoNotFollowNote integrationId="i1" />)
    expect(screen.getByRole('status')).toHaveTextContent(
      'Tickets do not move: "Finding moves, ticket follows" is off for this connection.'
    )
  })

  it('is silent when it is on or unknown', () => {
    sync({ ticket_follows_finding: true })
    const { container, rerender } = render(<TicketsDoNotFollowNote integrationId="i1" />)
    expect(container).toBeEmptyDOMElement()
    m.data = undefined
    rerender(<TicketsDoNotFollowNote integrationId="i1" />)
    expect(container).toBeEmptyDOMElement()
  })
})
