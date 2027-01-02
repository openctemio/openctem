/**
 * A task can be corrected on its page: title, owner (a person or a team) and
 * date, with the server's own rules: a new owner who cannot see the task's
 * findings needs the assigner's consent, and the assigner needs the right to
 * give it.
 */
import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver
Element.prototype.scrollIntoView ??= function () {}

const perms = vi.hoisted(() => ({ assign: false }))
vi.mock('@/context/permission-provider', () => ({
  usePermissions: () => ({
    hasPermission: (p: string) => (p.includes('assign') ? perms.assign : true),
  }),
}))
vi.mock('../api/use-owner-names', () => ({
  useOwnerNames: () => ({
    users: [
      { id: 'u1', name: 'Hoa' },
      { id: 'u2', name: 'Sam' },
    ],
    groups: [{ id: 'g1', name: 'Payments' }],
    usersState: { allowed: true, loading: false, error: false },
    groupsState: { allowed: true, loading: false, error: false },
  }),
}))
vi.mock('../api/use-owner-access', async (orig) => ({
  ...(await orig<typeof import('../api/use-owner-access')>()),
  useOwnerCandidates: () => ({
    data: {
      findings: 3,
      candidates: [
        { type: 'user', id: 'u1', name: 'Hoa', missing_findings: 0, missing_assets: 0 },
        { type: 'user', id: 'u2', name: 'Sam', missing_findings: 3, missing_assets: 2 },
        { type: 'team', id: 'g1', name: 'Payments', missing_findings: 0, missing_assets: 0 },
      ],
    },
  }),
}))

import { EditTaskDialog } from '../components/task-dialogs'
import type { RemediationTask } from '../api/types'

const task = {
  id: 't1',
  version: 4,
  title: 'Patch the gateway',
  assignee_user_id: 'u1',
  deadline: '2027-03-05T12:00:00Z',
  deadline_source: 'manual',
  counts: { open: 3, in_progress: 0 },
} as unknown as RemediationTask

function setup() {
  const onSave = vi.fn()
  render(<EditTaskDialog task={task} open onOpenChange={() => {}} onSave={onSave} />)
  return { onSave, user: userEvent.setup() }
}

describe('EditTaskDialog', () => {
  it('shows the task as it is and saves nothing until something changed', () => {
    setup()
    expect(screen.getByLabelText('Task title')).toHaveValue('Patch the gateway')
    expect(screen.getByLabelText('Deadline')).toHaveValue('2027-03-05')
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()
  })

  it('sends only the title when only the title changed', async () => {
    const { onSave, user } = setup()
    const title = screen.getByLabelText('Task title')
    await user.clear(title)
    await user.type(title, 'Patch the edge gateway')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(onSave).toHaveBeenCalledWith({ title: 'Patch the edge gateway' })
  })

  it('edits the description with the same Save', async () => {
    const { onSave, user } = setup()
    await user.type(screen.getByLabelText('Description'), 'Ask the payments team first')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(onSave).toHaveBeenCalledWith({ description: 'Ask the payments team first' })
  })

  it('shows the description the task has now when it is opened again', () => {
    const dialog = (open: boolean, description: string) => (
      <EditTaskDialog
        task={{ ...task, description }}
        open={open}
        onOpenChange={() => {}}
        onSave={() => {}}
      />
    )
    const view = render(dialog(true, 'First note'))
    view.rerender(dialog(false, 'First note'))
    view.rerender(dialog(true, 'Second note'))
    expect(screen.getByLabelText('Description')).toHaveValue('Second note')
  })

  it('changes and clears the date', async () => {
    const { onSave, user } = setup()
    const date = screen.getByLabelText('Deadline')
    await user.clear(date)
    await user.type(date, '2027-04-01')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    // The end of the picked day where the reader is.
    expect(onSave).toHaveBeenLastCalledWith({
      deadline: new Date(2027, 3, 1, 23, 59, 59).toISOString(),
    })
    await user.clear(date)
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(onSave).toHaveBeenLastCalledWith({ deadline: null })
  })

  it('moves the task to a team and clears the person', async () => {
    const { onSave, user } = setup()
    await user.click(screen.getByRole('combobox', { name: 'Assignee' }))
    await user.click(await screen.findByRole('option', { name: /Payments/ }))
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(onSave).toHaveBeenCalledWith({ assignee_user_id: null, assignee_group_id: 'g1' })
  })

  it('does not let a person without the assign right pick an owner who cannot see the findings', async () => {
    perms.assign = false
    const { user } = setup()
    await user.click(screen.getByRole('combobox', { name: 'Assignee' }))
    expect(await screen.findByRole('option', { name: /Sam/ })).toHaveAttribute(
      'aria-disabled',
      'true'
    )
  })
})
