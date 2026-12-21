/**
 * "Assign to owners" reports the fallback chain: people, teams and the
 * findings left in the No owner list, which the toast opens.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const post = vi.hoisted(() => vi.fn())
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn(), warning: vi.fn() }))
const push = vi.hoisted(() => vi.fn())
vi.mock('@/lib/api/client', () => ({ post }))
vi.mock('sonner', () => ({ toast }))
vi.mock('next/navigation', () => ({ useRouter: () => ({ push }) }))

import { AutoAssignDialog } from '../auto-assign-dialog'

async function run(result: Record<string, unknown>) {
  post.mockResolvedValue(result)
  render(<AutoAssignDialog open onOpenChange={() => {}} />)
  await userEvent.click(screen.getByRole('button', { name: 'Assign to owners' }))
}

describe('Assign to owners', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('counts team routing as assigned and links the No owner list', async () => {
    await run({ assigned: 2, secondary: 1, to_team: 3, unassigned: 4, by_owner: {} })
    expect(toast.success).toHaveBeenCalledTimes(1)
    const [title, opts] = toast.success.mock.calls[0]
    expect(title).toMatch(/5/)
    expect(opts.description).toMatch(/3 findings to a team/)
    expect(opts.description).toMatch(/4 findings have no asset owner/)
    opts.action.onClick()
    expect(push).toHaveBeenCalledWith('/findings?no_owner=true')
  })

  it('warns when nothing was assigned', async () => {
    await run({ assigned: 0, secondary: 0, to_team: 0, unassigned: 2, by_owner: {} })
    expect(toast.warning).toHaveBeenCalledTimes(1)
    expect(toast.success).not.toHaveBeenCalled()
  })

  it('offers no link when every finding found an owner', async () => {
    await run({ assigned: 1, secondary: 0, to_team: 0, unassigned: 0, by_owner: {} })
    expect(toast.success.mock.calls[0][1].action).toBeUndefined()
  })
})
