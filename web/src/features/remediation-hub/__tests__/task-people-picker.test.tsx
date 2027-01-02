/**
 * Somebody who gives work without reading the member and team lists still has
 * people to pick: the task's owner candidates, searched as they type. Who may
 * also confirm findings is offered to confirm the New ones, never by default.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver
Element.prototype.scrollIntoView ??= function () {}

const state = vi.hoisted(() => ({ perms: new Set<string>(), lists: false, asked: [] as string[] }))
vi.mock('@/context/permission-provider', () => ({
  usePermissions: () => ({ hasPermission: (p: string) => state.perms.has(p) }),
}))
vi.mock('../api/use-owner-names', () => ({
  useOwnerNames: () => ({
    users: state.lists ? [{ id: 'u1', name: 'Hoa' }] : [],
    groups: state.lists ? [{ id: 'g1', name: 'Payments' }] : [],
    usersState: { allowed: state.lists, loading: false, error: false },
    groupsState: { allowed: state.lists, loading: false, error: false },
  }),
}))
vi.mock('../api/use-owner-access', async (orig) => ({
  ...(await orig<typeof import('../api/use-owner-access')>()),
  useOwnerCandidates: (_s: unknown, q: string, enabled: boolean) => {
    if (enabled && q) state.asked.push(q)
    const all = [
      { type: 'user', id: 'u1', name: 'Hoa', missing_findings: 0, missing_assets: 0 },
      { type: 'user', id: 'u2', name: 'Devi', missing_findings: 3, missing_assets: 2 },
      { type: 'team', id: 'g1', name: 'Payments', missing_findings: 0, missing_assets: 0 },
    ]
    const candidates = q ? all.filter((c) => c.name.toLowerCase().includes(q.toLowerCase())) : all
    return { data: enabled ? { findings: 3, candidates } : undefined }
  },
}))

import { Permission } from '@/lib/permissions'
import { EditTaskDialog } from '../components/task-dialogs'
import type { RemediationTask } from '../api/types'

const task = {
  id: 't1',
  version: 4,
  title: 'Patch the gateway',
  counts: { open: 3, in_progress: 0 },
} as unknown as RemediationTask

function setup(perms: string[]) {
  state.perms = new Set(perms)
  const onSave = vi.fn()
  render(<EditTaskDialog task={task} open onOpenChange={() => {}} onSave={onSave} />)
  return { onSave, user: userEvent.setup() }
}

const openPicker = (user: ReturnType<typeof userEvent.setup>) =>
  user.click(screen.getByRole('combobox', { name: 'Assignee' }))
const save = () => screen.getByRole('button', { name: 'Save' })
const confirmTick = () => screen.queryByRole('checkbox', { name: /Confirm them too/ })

describe('giving a task without the member list', () => {
  beforeEach(() => {
    state.lists = false
    state.asked = []
  })

  it('offers people and teams, and assigns the one picked', async () => {
    const { onSave, user } = setup([Permission.FindingsAssign])
    await openPicker(user)
    expect(await screen.findByRole('option', { name: /Payments/ })).toBeInTheDocument()
    await user.click(screen.getByRole('option', { name: /Hoa/ }))
    await user.click(save())
    expect(onSave).toHaveBeenCalledWith({ assignee_user_id: 'u1', assignee_group_id: null })
  })

  it('asks the server for the words typed, once', async () => {
    const { user } = setup([Permission.FindingsAssign])
    await openPicker(user)
    await user.type(screen.getByPlaceholderText(/Search/), 'dev')
    await waitFor(() => expect(state.asked.length).toBeGreaterThan(0))
    expect(new Set(state.asked)).toEqual(new Set(['dev']))
    expect(screen.getByRole('option', { name: /Devi/ })).toBeInTheDocument()
    expect(screen.queryByRole('option', { name: /Hoa/ })).not.toBeInTheDocument()
  })

  it('still asks consent for a person who cannot see the findings', async () => {
    const { user } = setup([Permission.FindingsAssign])
    await openPicker(user)
    await user.click(await screen.findByRole('option', { name: /Devi/ }))
    expect(screen.getByTestId('owner-consent')).toBeInTheDocument()
    expect(save()).toBeDisabled()
  })

  it('does not let somebody without the assign right pick that person', async () => {
    const { user } = setup([])
    await openPicker(user)
    expect(await screen.findByRole('option', { name: /Devi/ })).toHaveAttribute(
      'aria-disabled',
      'true'
    )
  })

  it('picks from the member list as before when it can be read', async () => {
    state.lists = true
    const { user } = setup([Permission.FindingsAssign])
    await openPicker(user)
    await user.type(screen.getByPlaceholderText(/Search/), 'ho')
    expect(await screen.findByRole('option', { name: /Hoa/ })).toBeInTheDocument()
    expect(state.asked).toEqual([])
  })
})

describe('confirming the New findings while giving the work', () => {
  beforeEach(() => {
    state.lists = true
    state.asked = []
  })

  it('is offered unticked, and sent only when ticked', async () => {
    const { onSave, user } = setup([Permission.FindingsAssign, Permission.FindingsStatus])
    expect(confirmTick()).not.toBeInTheDocument()
    await openPicker(user)
    await user.click(await screen.findByRole('option', { name: /Hoa/ }))
    expect(confirmTick()).not.toBeChecked()
    await user.click(save())
    expect(onSave).toHaveBeenLastCalledWith({ assignee_user_id: 'u1', assignee_group_id: null })
    await user.click(confirmTick()!)
    await user.click(save())
    expect(onSave).toHaveBeenLastCalledWith({
      assignee_user_id: 'u1',
      assignee_group_id: null,
      confirm_new: true,
    })
  })

  it('is not offered without the right to confirm', async () => {
    const { user } = setup([Permission.FindingsAssign])
    await openPicker(user)
    await user.click(await screen.findByRole('option', { name: /Hoa/ }))
    expect(confirmTick()).not.toBeInTheDocument()
  })
})
