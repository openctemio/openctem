import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, within, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { LoweringNotice } from '../lowering-notice'

const state = { data: undefined as unknown, canApply: true }
const mutate = vi.fn()
const post = vi.fn()

vi.mock('swr', () => ({ default: vi.fn(() => ({ data: state.data, mutate })) }))
vi.mock('@/lib/api/client', () => ({
  get: vi.fn(),
  post: (...args: unknown[]) => post(...args),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('@/lib/permissions', () => ({
  Permission: { SLARead: 'settings:sla:read', SLAWrite: 'settings:sla:write' },
  useHasPermission: (p: string) => p === 'settings:sla:read' || state.canApply,
}))

const pending = {
  pending: true,
  ends_at: '2027-01-30T00:00:00Z',
  impact: { raised: 412, to_p0: 0, to_p1: 38 },
}

describe('LoweringNotice', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    state.data = pending
    state.canApply = true
    post.mockResolvedValue({})
  })

  it('shows nothing for an organization without a notice period', () => {
    state.data = { pending: false }
    const { container } = render(<LoweringNotice />)
    expect(container).toBeEmptyDOMElement()
  })

  it('says the date, what moves, and that due dates may come closer', () => {
    render(<LoweringNotice />)
    expect(screen.getByText(/New priority rule from/)).toBeInTheDocument()
    expect(
      screen.getByText(/412 findings will move up, 38 to P1 and 0 to P0\./)
    ).toBeInTheDocument()
    expect(screen.getByText(/due dates may come closer/)).toBeInTheDocument()
  })

  it('applies only after a confirmation', async () => {
    const user = userEvent.setup()
    render(<LoweringNotice />)
    await user.click(screen.getByRole('button', { name: 'Apply now' }))
    expect(post).not.toHaveBeenCalled()
    const dialog = await screen.findByRole('alertdialog')
    await user.click(within(dialog).getByRole('button', { name: 'Apply now' }))
    await waitFor(() =>
      expect(post).toHaveBeenCalledWith('/api/v1/sla-policies/control-lowering/apply', {})
    )
    expect(mutate).toHaveBeenCalled()
  })

  it('offers no button without the permission to change SLA settings', () => {
    state.canApply = false
    render(<LoweringNotice />)
    expect(screen.queryByRole('button', { name: 'Apply now' })).toBeNull()
  })
})
