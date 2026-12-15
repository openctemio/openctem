/**
 * CreateJiraEpicDialog tests:
 * - hidden when no campaign, shown (with name) when a campaign is set
 * - Create disabled until a project key is entered
 * - trigger called with the upper-cased project key
 * - the tracker check is asked only while the dialog is open; no tracker blocks Create
 */

import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { CreateJiraEpicDialog } from '../create-jira-epic-dialog'

const mockTrigger = vi.fn()
const state = vi.hoisted(() => ({
  tracker: undefined as boolean | undefined,
  asked: [] as boolean[],
}))
vi.mock('@/features/findings/hooks/use-can-create-ticket', () => ({
  useTicketTrackerConnected: (enabled: boolean) => {
    state.asked.push(enabled)
    return enabled ? state.tracker : undefined
  },
}))
vi.mock('@/features/remediation/api/use-remediation-campaigns', () => ({
  useCreateCampaignTicket: vi.fn(() => ({ trigger: mockTrigger, isMutating: false })),
}))

vi.mock('sonner', () => ({
  toast: { success: vi.fn(), info: vi.fn(), error: vi.fn() },
}))

describe('CreateJiraEpicDialog', () => {
  beforeEach(() => {
    mockTrigger.mockReset()
    state.tracker = undefined
    state.asked = []
    mockTrigger.mockResolvedValue({
      issue_key: 'SEC-1',
      issue_url: 'https://x/browse/SEC-1',
      already_existed: false,
    })
  })

  it('does not render when no campaign is selected', () => {
    render(<CreateJiraEpicDialog campaign={null} onOpenChange={() => {}} />)
    expect(screen.queryByText('Create Jira Epic')).not.toBeInTheDocument()
  })

  it('renders with the campaign name when open', () => {
    render(
      <CreateJiraEpicDialog campaign={{ id: 'c1', name: 'Fix Log4j' }} onOpenChange={() => {}} />
    )
    expect(screen.getByText('Create Jira epic')).toBeInTheDocument()
    expect(screen.getByText('Fix Log4j')).toBeInTheDocument()
  })

  it('disables Create until a project key is entered, then triggers with upper-cased key', async () => {
    const user = userEvent.setup()
    render(
      <CreateJiraEpicDialog campaign={{ id: 'c1', name: 'Fix Log4j' }} onOpenChange={() => {}} />
    )

    const createBtn = screen.getByRole('button', { name: /create epic/i })
    expect(createBtn).toBeDisabled()

    await user.type(screen.getByLabelText(/jira project key/i), 'sec')
    expect(createBtn).toBeEnabled()

    await user.click(createBtn)
    expect(mockTrigger).toHaveBeenCalledWith({ project_key: 'SEC' })
  })

  it('does not ask for the trackers while the dialog is closed', () => {
    render(<CreateJiraEpicDialog campaign={null} onOpenChange={() => {}} />)
    expect(state.asked.every((a) => a === false)).toBe(true)
  })

  it('says Connect Jira first, and blocks Create, when no tracker is connected', async () => {
    state.tracker = false
    const user = userEvent.setup()
    render(<CreateJiraEpicDialog campaign={{ id: 'c1', name: 'Q4' }} onOpenChange={() => {}} />)
    expect(state.asked.at(-1)).toBe(true)
    expect(screen.getByText('Connect Jira first in the ticketing settings.')).toBeInTheDocument()
    await user.type(screen.getByLabelText(/jira project key/i), 'sec')
    expect(screen.getByRole('button', { name: /create epic/i })).toBeDisabled()
  })

  it('shows no notice while the tracker is connected or not known', () => {
    for (const known of [true, undefined]) {
      state.tracker = known
      const { unmount } = render(
        <CreateJiraEpicDialog campaign={{ id: 'c1', name: 'Q4' }} onOpenChange={() => {}} />
      )
      expect(screen.queryByText('Connect Jira first in the ticketing settings.')).toBeNull()
      unmount()
    }
  })
})
