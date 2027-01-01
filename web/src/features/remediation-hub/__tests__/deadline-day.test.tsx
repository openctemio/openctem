/**
 * The edit dialog shows the same day the task page shows: the reader's day,
 * not the UTC one. Run in a zone east of UTC, where the two differ.
 */

import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

vi.mock('@/context/permission-provider', () => ({
  usePermissions: () => ({ hasPermission: () => true }),
}))
vi.mock('../api/use-owner-names', () => ({
  useOwnerNames: () => ({
    users: [],
    groups: [],
    usersState: { allowed: true, loading: false, error: false },
    groupsState: { allowed: true, loading: false, error: false },
  }),
}))
vi.mock('../api/use-owner-access', async (orig) => ({
  ...(await orig<typeof import('../api/use-owner-access')>()),
  useOwnerCandidates: () => ({ data: undefined }),
}))

import { EditTaskDialog } from '../components/task-dialogs'
import type { RemediationTask } from '../api/types'

const zone = process.env.TZ
beforeAll(() => {
  process.env.TZ = 'Asia/Ho_Chi_Minh'
})
afterAll(() => {
  process.env.TZ = zone
})

const task = {
  id: 't1',
  title: 'Patch the gateway',
  deadline: '2026-12-12T17:28:59Z',
  version: 1,
} as unknown as RemediationTask

describe('task deadline in the edit dialog', () => {
  it('is the day the reader sees, and a rename does not move it', async () => {
    const onSave = vi.fn()
    render(<EditTaskDialog task={task} open onOpenChange={() => {}} onSave={onSave} />)
    expect(screen.getByLabelText('Deadline')).toHaveValue('2026-12-13')
    const user = userEvent.setup()
    await user.type(screen.getByLabelText('Task title'), ' now')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(onSave).toHaveBeenCalledWith({ title: 'Patch the gateway now' })
  })
})
