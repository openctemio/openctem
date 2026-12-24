import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { saveSecondApproval } from '../api/use-platform-settings'
import { SecondApprovalSwitch } from '../components/second-approval-switch'
import type { SecondApprovalSettings } from '../types'

const state = vi.hoisted(() => ({ data: undefined as unknown, mutate: vi.fn() }))

vi.mock('../api/use-platform-settings', () => ({
  useSecondApproval: () => ({ data: state.data, mutate: state.mutate }),
  saveSecondApproval: vi.fn(),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const settings = (over: Partial<SecondApprovalSettings> = {}): SecondApprovalSettings => ({
  enabled: false,
  source: 'default',
  can_enable: true,
  version: 0,
  ...over,
})

const LABEL = 'Networks and roles too'

describe('Second approval switch', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vi.mocked(saveSecondApproval).mockResolvedValue(settings({ enabled: true, version: 1 }))
  })

  it('shows nothing until the setting is known', () => {
    state.data = undefined
    const { container } = render(<SecondApprovalSwitch />)
    expect(container).toBeEmptyDOMElement()
  })

  it('is off by default and turns on with a reason', async () => {
    state.data = settings()
    const user = userEvent.setup()
    render(<SecondApprovalSwitch />)
    const sw = screen.getByRole('switch', { name: LABEL })
    expect(sw).not.toBeChecked()
    expect(sw).toBeEnabled()
    await user.click(sw)
    const dialog = screen.getByRole('alertdialog')
    const confirm = within(dialog).getByRole('button', { name: 'Turn on' })
    expect(confirm).toBeDisabled()
    await user.type(within(dialog).getByLabelText(/^reason$/i), 'Two owners now, ticket 7')
    await user.click(confirm)
    await waitFor(() =>
      expect(saveSecondApproval).toHaveBeenCalledWith({
        enabled: true,
        reason: 'Two owners now, ticket 7',
        version: 0,
      })
    )
    await waitFor(() => expect(state.mutate).toHaveBeenCalled())
  })

  it('is disabled with a hint while no other platform owner can approve', () => {
    state.data = settings({ can_enable: false })
    render(<SecondApprovalSwitch />)
    expect(screen.getByRole('switch', { name: LABEL })).toBeDisabled()
    expect(screen.getByText('Add another platform owner first')).toBeInTheDocument()
  })

  it('turning it off says the other owner must approve, then saves', async () => {
    state.data = settings({ enabled: true, source: 'console', version: 3, can_enable: false })
    const user = userEvent.setup()
    render(<SecondApprovalSwitch />)
    const sw = screen.getByRole('switch', { name: LABEL })
    expect(sw).toBeChecked()
    // Turning off stays possible even with no other owner: the API applies the single-owner rule.
    expect(sw).toBeEnabled()
    await user.click(sw)
    const dialog = screen.getByRole('alertdialog')
    expect(
      within(dialog).getByText(/another platform owner must approve this first/i)
    ).toBeInTheDocument()
    await user.type(within(dialog).getByLabelText(/^reason$/i), 'Back to one owner')
    await user.click(within(dialog).getByRole('button', { name: 'Turn off' }))
    await waitFor(() =>
      expect(saveSecondApproval).toHaveBeenCalledWith({
        enabled: false,
        reason: 'Back to one owner',
        version: 3,
      })
    )
  })

  it('keeps the switch where it was when nobody confirms', async () => {
    state.data = settings()
    const user = userEvent.setup()
    render(<SecondApprovalSwitch />)
    await user.click(screen.getByRole('switch', { name: LABEL }))
    await user.click(
      within(screen.getByRole('alertdialog')).getByRole('button', { name: /cancel/i })
    )
    expect(saveSecondApproval).not.toHaveBeenCalled()
    expect(screen.getByRole('switch', { name: LABEL })).not.toBeChecked()
  })
})
