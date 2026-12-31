import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import type { AIBudget } from '../api/use-ai-budget'

const state = vi.hoisted(() => ({
  data: undefined as AIBudget | undefined,
  save: vi.fn(),
  remove: vi.fn(),
  mutate: vi.fn(),
  toastError: vi.fn(),
}))
vi.mock('../api/use-ai-budget', () => ({
  useAIBudget: () => ({
    data: state.data,
    error: undefined,
    isLoading: false,
    mutate: state.mutate,
  }),
  saveAIBudget: (...a: unknown[]) => state.save(...a),
  removeAIBudget: (...a: unknown[]) => state.remove(...a),
}))
vi.mock('sonner', () => ({
  toast: { success: vi.fn(), error: (...a: unknown[]) => state.toastError(...a) },
}))

import { OrganizationAIBudgetPanel } from '../components/organization-ai-budget-panel'

const budget: AIBudget = {
  monthly_tokens: 1000000,
  used: 250000,
  left: 750000,
  set_by_administrator: true,
  enforced: true,
  resets_at: '2027-01-01T00:00:00Z',
}

describe('OrganizationAIBudgetPanel', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    state.data = budget
  })

  it('shows the budget, what is used, what is left and when it starts again', () => {
    render(<OrganizationAIBudgetPanel tenantId="t-1" canManage />)
    expect(screen.getByText('1,000,000')).toBeInTheDocument()
    expect(screen.getByText('250,000')).toBeInTheDocument()
    expect(screen.getByText('750,000')).toBeInTheDocument()
    // The month is a UTC month, whatever zone the reader is in.
    expect(screen.getByText('Jan 1, 2027')).toBeInTheDocument()
  })

  it('says when there is no limit, and when nothing is refused', () => {
    state.data = { ...budget, monthly_tokens: 0, left: 0 }
    const { rerender } = render(<OrganizationAIBudgetPanel tenantId="t-1" canManage />)
    expect(screen.getAllByText('No limit').length).toBeGreaterThan(0)
    expect(screen.queryByText('0')).not.toBeInTheDocument()
    state.data = { ...budget, enforced: false }
    rerender(<OrganizationAIBudgetPanel tenantId="t-1" canManage />)
    expect(screen.getByText(/switched off on this installation/)).toBeInTheDocument()
  })

  it('says the monthly number does not apply to an organization on its own key', () => {
    state.data = { ...budget, own_provider: true }
    render(<OrganizationAIBudgetPanel tenantId="t-1" canManage />)
    expect(screen.getByText(/uses its own AI key/)).toBeInTheDocument()
    expect(screen.getAllByText('Does not apply')).toHaveLength(2)
    expect(screen.queryByText('1,000,000')).not.toBeInTheDocument()
    expect(screen.queryByText('750,000')).not.toBeInTheDocument()
  })

  it('sets a number for the organization of the page; an empty field is not no limit', async () => {
    const user = userEvent.setup()
    state.save.mockResolvedValue(budget)
    render(<OrganizationAIBudgetPanel tenantId="t-1" canManage />)
    await user.click(screen.getByRole('button', { name: 'Change' }))
    const field = screen.getByLabelText('Tokens each month')
    const save = screen.getByRole('button', { name: 'Save' })
    await user.clear(field)
    expect(save).toBeDisabled()
    for (const wrong of ['-1', '1.5', '1000000000001', 'many']) {
      await user.clear(field)
      await user.type(field, wrong)
      expect(save).toBeDisabled()
    }
    await user.clear(field)
    await user.type(field, '60000000')
    await user.click(save)
    await waitFor(() => expect(state.save).toHaveBeenCalledWith('t-1', 60000000))
  })

  it('goes back to the default after a question', async () => {
    const user = userEvent.setup()
    state.remove.mockResolvedValue({ ...budget, set_by_administrator: false })
    render(<OrganizationAIBudgetPanel tenantId="t-1" canManage />)
    await user.click(screen.getByRole('button', { name: 'Use the default' }))
    expect(state.remove).not.toHaveBeenCalled()
    const dialog = await screen.findByRole('alertdialog')
    await user.click(within(dialog).getByRole('button', { name: 'Use the default' }))
    await waitFor(() => expect(state.remove).toHaveBeenCalledWith('t-1'))
  })

  it('offers no default to go back to while it holds, and no change without the right', () => {
    state.data = { ...budget, set_by_administrator: false }
    const { rerender } = render(<OrganizationAIBudgetPanel tenantId="t-1" canManage />)
    expect(screen.queryByRole('button', { name: 'Use the default' })).not.toBeInTheDocument()
    state.data = budget
    rerender(<OrganizationAIBudgetPanel tenantId="t-1" canManage={false} />)
    expect(screen.queryByRole('button')).not.toBeInTheDocument()
    expect(screen.getByText(/needs a role that includes/)).toBeInTheDocument()
  })

  it('keeps the dialog open and says why when saving fails', async () => {
    const user = userEvent.setup()
    state.save.mockRejectedValue(new Error('Confirm your second factor'))
    render(<OrganizationAIBudgetPanel tenantId="t-1" canManage />)
    await user.click(screen.getByRole('button', { name: 'Change' }))
    await user.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(state.toastError).toHaveBeenCalledWith('Confirm your second factor'))
    expect(screen.getByLabelText('Tokens each month')).toBeInTheDocument()
  })
})
