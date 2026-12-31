/**
 * The form makes a code name the API accepts, and says what is wrong with one
 * at its field instead of sending it: "My tool" became my_tool, which the API
 * always refused.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const create = vi.hoisted(() => vi.fn())
vi.mock('@/lib/api/capability-hooks', () => ({
  useCreateCapability: () => ({ trigger: create }),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

import { CreateCapabilityDialog } from '../create-capability-dialog'

beforeEach(() => {
  create.mockReset()
  create.mockResolvedValue({})
})

const setup = () => {
  render(<CreateCapabilityDialog open onOpenChange={vi.fn()} />)
  return {
    user: userEvent.setup(),
    display: screen.getByLabelText('Display name'),
    name: screen.getByLabelText('Code name'),
    submit: screen.getByRole('button', { name: 'Create capability' }),
  }
}

describe('CreateCapabilityDialog', () => {
  it('makes the code name while the display name is typed, and sends it', async () => {
    const { user, display, name, submit } = setup()
    await user.type(display, 'Năng lực thử')
    expect(name).toHaveValue('nang-luc-thu')
    await user.click(submit)
    await waitFor(() => expect(create).toHaveBeenCalledTimes(1))
    expect(create.mock.calls[0][0]).toMatchObject({
      name: 'nang-luc-thu',
      display_name: 'Năng lực thử',
    })
  })

  it('leaves a code name somebody wrote as it is', async () => {
    const { user, display, name } = setup()
    await user.type(name, 'own-name')
    await user.type(display, 'My tool')
    expect(name).toHaveValue('own-name')
  })

  it.each([
    ['my_tool', /Use lowercase letters, digits and hyphens/],
    ['admin', /kept for the platform/],
  ])('marks %s at its field and sends nothing', async (bad, message) => {
    const { user, display, name, submit } = setup()
    await user.type(display, 'My tool')
    await user.clear(name)
    await user.type(name, bad)
    await user.click(submit)
    expect(await screen.findByText(message)).toBeInTheDocument()
    expect(name).toHaveAttribute('aria-invalid', 'true')
    expect(create).not.toHaveBeenCalled()
  })
})
