import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const api = vi.hoisted(() => ({
  data: { mappings: {} as Record<string, string> } as
    { mappings: Record<string, string> } | undefined,
  error: undefined as unknown,
  mutate: vi.fn(),
  save: vi.fn(),
}))
vi.mock('../api/use-scim-tokens', () => ({
  useScimGroupMappings: () => ({
    data: api.data,
    error: api.error,
    isLoading: false,
    mutate: api.mutate,
  }),
  saveScimGroupMappings: api.save,
}))
const toasts = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }))
vi.mock('sonner', () => ({ toast: toasts }))

import { ScimGroupRoles, mappingsOf } from '../components/scim-group-roles'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

beforeEach(() => {
  api.data = { mappings: { 'ops-admins': 'admin', 'sec-team': 'member' } }
  api.error = undefined
  vi.clearAllMocks()
  api.save.mockImplementation(async (m: Record<string, string>) => ({ mappings: m }))
})

describe('mappingsOf', () => {
  it('drops blank group names and trims', () => {
    expect(
      mappingsOf([
        { key: 1, group: ' a ', role: 'viewer' },
        { key: 2, group: '  ', role: 'admin' },
      ])
    ).toEqual({ a: 'viewer' })
  })
})

describe('ScimGroupRoles', () => {
  it('lists the saved mappings', () => {
    render(<ScimGroupRoles isOwner />)
    const rows = screen.getAllByTestId('group-role-row')
    expect(rows).toHaveLength(2)
    expect(within(rows[0]).getByRole('textbox')).toHaveValue('ops-admins')
  })

  it('shows the empty state', () => {
    api.data = { mappings: {} }
    render(<ScimGroupRoles isOwner />)
    expect(screen.getByText('No group roles')).toBeInTheDocument()
  })

  it('locks admin groups for a non-owner', () => {
    render(<ScimGroupRoles isOwner={false} />)
    const [adminRow, memberRow] = screen.getAllByTestId('group-role-row')
    expect(within(adminRow).getByRole('textbox')).toBeDisabled()
    expect(within(adminRow).getByRole('button', { name: /Remove/ })).toBeDisabled()
    expect(within(memberRow).getByRole('textbox')).not.toBeDisabled()
    expect(
      screen.getByText('Only the owner can add, change or remove an admin group.')
    ).toBeInTheDocument()
  })

  it('adds a group and saves every mapping', async () => {
    render(<ScimGroupRoles isOwner />)
    await userEvent.click(screen.getByRole('button', { name: 'Add group' }))
    const rows = screen.getAllByTestId('group-role-row')
    await userEvent.type(within(rows[2]).getByRole('textbox'), 'auditors')
    await userEvent.click(screen.getByRole('button', { name: /^Save/ }))
    await waitFor(() =>
      expect(api.save).toHaveBeenCalledWith({
        'ops-admins': 'admin',
        'sec-team': 'member',
        auditors: 'member',
      })
    )
    expect(toasts.success).toHaveBeenCalledWith('Group roles saved')
  })

  it('removes a group', async () => {
    render(<ScimGroupRoles isOwner />)
    await userEvent.click(screen.getByRole('button', { name: 'Remove sec-team' }))
    await userEvent.click(screen.getByRole('button', { name: /^Save/ }))
    await waitFor(() => expect(api.save).toHaveBeenCalledWith({ 'ops-admins': 'admin' }))
  })

  it('keeps the edits when saving fails', async () => {
    api.save.mockRejectedValue(new Error('Only the organization owner can map a group'))
    render(<ScimGroupRoles isOwner />)
    await userEvent.click(screen.getByRole('button', { name: 'Remove sec-team' }))
    await userEvent.click(screen.getByRole('button', { name: /^Save/ }))
    await waitFor(() => expect(toasts.error).toHaveBeenCalled())
    expect(screen.getAllByTestId('group-role-row')).toHaveLength(1)
  })
})
