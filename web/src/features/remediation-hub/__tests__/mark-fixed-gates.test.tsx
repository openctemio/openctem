/**
 * Who is offered "Mark as fixed" (the task's assignee without remediation
 * write, from the server's can_mark_fixed) and what the answer says.
 */
import { describe, expect, it, vi, beforeEach } from 'vitest'
import { render, renderHook, screen } from '@testing-library/react'
import type { RemediationTask } from '../api/types'
import { useTaskActions } from '../components/use-task-actions'
import { MarkFixedDialog } from '../components/task-dialogs'

const state = vi.hoisted(() => ({ perms: new Set<string>() }))
vi.mock('@/context/permission-provider', () => ({
  usePermissions: () => ({ hasPermission: (p: string) => state.perms.has(p) }),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const task = (over: Partial<RemediationTask> = {}) =>
  ({
    id: 't1',
    title: 'Upgrade openssl',
    state: 'open',
    version: 1,
    hidden_members: 0,
    counts: { total: 3, open: 3, in_progress: 0 },
    ...over,
  }) as RemediationTask

const actions = (t: RemediationTask) => renderHook(() => useTaskActions(t, vi.fn())).result.current

describe('who is offered Mark as fixed', () => {
  beforeEach(() => {
    state.perms = new Set(['findings:fix_apply'])
  })

  it('the assignee: the button, and no menu to change the task', () => {
    const a = actions(task({ can_mark_fixed: true }))
    expect(a.canReport).toBe(true)
    expect(a.primary).not.toBeNull()
    expect(a.menu).toHaveLength(0)
  })

  it('not somebody else, and not without the fix-apply permission', () => {
    expect(actions(task()).primary).toBeNull()
    state.perms = new Set(['remediation:write'])
    expect(actions(task({ can_mark_fixed: true })).primary).toBeNull()
  })

  it('nothing open: neither the button nor the key', () => {
    state.perms.add('remediation:write')
    const a = actions(task({ counts: { total: 3, open: 0, in_progress: 0 } as never }))
    expect(a.canReport).toBe(false)
    expect(a.primary).toBeNull()
  })
})

describe('the answer', () => {
  it('one line per reason, and who confirms the ones left New', () => {
    render(
      <MarkFixedDialog
        task={task()}
        open
        onOpenChange={vi.fn()}
        onConfirm={vi.fn()}
        result={{
          updated: 0,
          skipped: 0,
          failed: 3,
          validations_queued: 0,
          waiting_confirmation: 2,
          confirmers: ['Lan', 'Minh'],
          rows: ['a', 'b', 'c'].map((id) => ({
            finding_id: id,
            outcome: 'failed',
            reason: 'forbidden: only the assignee',
            code: 'not_fix_owner',
          })),
          task: task(),
        }}
      />
    )
    expect(
      screen.getByText('3 findings: Only its assignee, their team or the asset owner can report it')
    ).toBeInTheDocument()
    expect(screen.queryByText(/forbidden: only the assignee/)).not.toBeInTheDocument()
    expect(
      screen.getByText('2 findings wait to be confirmed as real. Who can: Lan, Minh.')
    ).toBeInTheDocument()
  })
})
