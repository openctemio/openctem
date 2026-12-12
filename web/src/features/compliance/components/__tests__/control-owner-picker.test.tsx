import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { ControlOwnerPicker } from '../control-owner-picker'

const membersArgs = vi.hoisted(() => ({ last: undefined as unknown }))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1' } }),
}))
vi.mock('@/features/organization/api/use-members', () => ({
  useMembers: (tenant: string | undefined, options: unknown) => {
    membersArgs.last = options
    return {
      members: tenant
        ? [
            { user_id: 'u1', name: 'An Tran', email: 'an@example.com' },
            { user_id: 'u2', name: '', email: 'binh@example.com' },
          ]
        : [],
      total: 2,
      isLoading: false,
    }
  },
}))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver
Element.prototype.scrollIntoView ??= () => {}

const onChange = vi.fn()
beforeEach(() => onChange.mockReset())

/**
 * The owner of a control is stored as a name. The field is a member picker
 * that also takes a typed name, so an owner outside the organization can be
 * set and a stored name that is nobody's member name is kept and shown.
 */
describe('ControlOwnerPicker', () => {
  it('shows a stored name that is not a member, as it is', () => {
    render(<ControlOwnerPicker id="owner" value="Outside Auditor Ltd" onChange={onChange} />)
    expect(screen.getByRole('button', { name: /Outside Auditor Ltd/ })).toBeInTheDocument()
    expect(onChange).not.toHaveBeenCalled()
  })

  it('lists the members and stores the chosen member by name', async () => {
    const user = userEvent.setup()
    render(<ControlOwnerPicker id="owner" value="" onChange={onChange} />)
    await user.click(screen.getByRole('button', { name: /Choose a member or type a name/ }))
    // A member without a name is listed by email.
    expect(await screen.findByRole('option', { name: /binh@example.com/ })).toBeInTheDocument()
    await user.click(screen.getByRole('option', { name: /An Tran/ }))
    expect(onChange).toHaveBeenCalledWith('An Tran')
  })

  it('takes a typed name that is nobody in the list', async () => {
    const user = userEvent.setup()
    render(<ControlOwnerPicker id="owner" value="" onChange={onChange} />)
    await user.click(screen.getByRole('button', { name: /Choose a member or type a name/ }))
    await user.type(screen.getByPlaceholderText('Search members or type a name'), 'Jane External')
    await user.click(await screen.findByRole('option', { name: 'Use "Jane External"' }))
    expect(onChange).toHaveBeenCalledWith('Jane External')
  })

  it('does not offer a typed name twice when it is a listed member', async () => {
    const user = userEvent.setup()
    render(<ControlOwnerPicker id="owner" value="" onChange={onChange} />)
    await user.click(screen.getByRole('button', { name: /Choose a member or type a name/ }))
    await user.type(screen.getByPlaceholderText('Search members or type a name'), 'an tran')
    expect(await screen.findByRole('option', { name: /An Tran/ })).toBeInTheDocument()
    expect(screen.queryByRole('option', { name: /^Use "/ })).toBeNull()
  })

  it('clears the owner only when asked', async () => {
    const user = userEvent.setup()
    render(<ControlOwnerPicker id="owner" value="Outside Auditor Ltd" onChange={onChange} />)
    await user.click(screen.getByRole('button', { name: /Outside Auditor Ltd/ }))
    await user.click(await screen.findByRole('option', { name: 'Remove the owner' }))
    expect(onChange).toHaveBeenCalledWith('')
  })
})
