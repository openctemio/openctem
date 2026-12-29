/**
 * Adding people to a team: search on the server (the organization can be larger
 * than one page), tick several, add them in one press; a refusal part way says
 * who is in and keeps the rest chosen.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { ApiClientError } from '@/lib/api/error-handler'

const addMember = vi.fn()
const asked: Array<{ search?: string }> = []
const PEOPLE = [
  { user_id: 'u1', name: 'Ana Le', email: 'ana@corp.example', kind: 'internal' },
  { user_id: 'u2', name: 'Bo Tran', email: 'bo@corp.example', kind: 'internal' },
  { user_id: 'u3', name: 'Chi Vu', email: 'chi@corp.example', kind: 'internal' },
  { user_id: 'u9', name: 'Pat Contractor', email: 'pat@vendor.example', kind: 'external' },
]

vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', slug: 'acme' } }),
}))
vi.mock('@/features/organization/api/use-members', () => ({
  useMembers: (_tenant?: string, options?: { search?: string }) => {
    asked.push({ search: options?.search })
    const q = (options?.search ?? '').toLowerCase()
    const members = PEOPLE.filter((p) => p.name.toLowerCase().includes(q))
    return { members, total: q ? members.length : 3000, isLoading: false, mutate: vi.fn() }
  },
}))
vi.mock('../../../api/use-groups', () => ({
  useGroupMembers: () => ({ members: [{ user_id: 'u3' }], totalCount: 1, mutate: vi.fn() }),
  useAddGroupMember: () => ({ addMember, isAdding: false }),
}))
vi.mock('../team-gains', () => ({ TeamGains: () => null }))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

import { AddMemberDialog } from '../add-member-dialog'

const show = (over: Partial<React.ComponentProps<typeof AddMemberDialog>> = {}) => {
  const props = { onOpenChange: vi.fn(), onAdded: vi.fn(), ...over }
  render(<AddMemberDialog open groupId="g1" requireEnd={false} {...props} />)
  return props
}

beforeEach(() => {
  addMember.mockReset().mockResolvedValue(undefined)
  asked.length = 0
})

describe('adding people to a team', () => {
  it('starts in the search, and searches the whole organization', async () => {
    show()
    expect(screen.getByRole('searchbox', { name: /Search people/ })).toHaveFocus()
    expect(screen.getByText(/The first 4 of 3,000/)).toBeInTheDocument()
    await userEvent.type(screen.getByRole('searchbox'), 'bo')
    await waitFor(() => expect(asked.at(-1)?.search).toBe('bo'))
    await waitFor(() => expect(screen.queryByText('Ana Le')).toBeNull())
  })

  it('adds several people in one press', async () => {
    const { onAdded, onOpenChange } = show()
    await userEvent.click(screen.getByRole('checkbox', { name: /Ana Le/ }))
    await userEvent.click(screen.getByRole('checkbox', { name: /Bo Tran/ }))
    await userEvent.click(screen.getByRole('button', { name: 'Add 2' }))
    await waitFor(() => expect(onOpenChange).toHaveBeenCalledWith(false))
    expect(addMember.mock.calls.map(([a]) => a.user_id)).toEqual(['u1', 'u2'])
    expect(onAdded).toHaveBeenCalledTimes(1)
  })

  it('marks who is in the team already', () => {
    show()
    expect(screen.getByRole('checkbox', { name: /Chi Vu/ })).toBeDisabled()
    expect(screen.getByText('In the team')).toBeInTheDocument()
  })

  it('says who was added and who was not when a request is refused part way', async () => {
    addMember
      .mockResolvedValueOnce(undefined)
      .mockRejectedValueOnce(new ApiClientError('You may not add this person', 'FORBIDDEN', 403))
    const { onAdded, onOpenChange } = show()
    await userEvent.click(screen.getByRole('checkbox', { name: /Ana Le/ }))
    await userEvent.click(screen.getByRole('checkbox', { name: /Bo Tran/ }))
    await userEvent.click(screen.getByRole('button', { name: 'Add 2' }))
    expect(await screen.findByText(/1 added\. Bo Tran was not/)).toBeInTheDocument()
    expect(onAdded).toHaveBeenCalledTimes(1)
    expect(onOpenChange).not.toHaveBeenCalled()
    expect(screen.getByRole('checkbox', { name: /Bo Tran/ })).toBeChecked()
    expect(screen.getByRole('checkbox', { name: /Ana Le/ })).not.toBeChecked()
  })

  it('a team with full data access cannot take someone from outside the organization', () => {
    show({ carriesFullData: true })
    expect(screen.getByTestId('add-member-outside-note')).toBeInTheDocument()
    expect(screen.getByRole('checkbox', { name: /Pat Contractor/ })).toBeDisabled()
    expect(screen.getByRole('checkbox', { name: /Ana Le/ })).toBeEnabled()
  })

  it('an external team proposes an end date and needs one', async () => {
    show({ requireEnd: true })
    await userEvent.click(screen.getByRole('checkbox', { name: /Pat Contractor/ }))
    const end = screen.getByLabelText('Membership ends')
    expect(end).not.toHaveValue('')
    expect(screen.getByRole('button', { name: 'Add 1' })).toBeEnabled()
    await userEvent.clear(end)
    expect(screen.getByRole('button', { name: 'Add 1' })).toBeDisabled()
  })
})
