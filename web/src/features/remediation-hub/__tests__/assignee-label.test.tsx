/**
 * Who does a task reads from the record itself, so a reader without the member
 * list still sees a name, and an assigned task is never shown as unassigned.
 */

import { describe, expect, it, vi } from 'vitest'
import { renderHook } from '@testing-library/react'

vi.mock('@/hooks/use-display-user', () => ({ useDisplayUser: () => ({ id: 'me' }) }))

import { taskAssignees, useAssigneeLabel } from '../lib/assignee'

const label = (task: Parameters<typeof taskAssignees>[0]) =>
  renderHook(() => useAssigneeLabel()).result.current(taskAssignees(task))

describe('assignee label', () => {
  it('uses the name sent with the task', () => {
    expect(label({ assignee_user_id: 'u1', assignee_name: 'Sam Fixer' })).toBe('Sam Fixer')
    expect(label({ assignee_group_id: 'g1', assignee_group_name: 'Ops' })).toBe('Ops')
  })

  it('says You to the person looking', () => {
    expect(label({ assignee_user_id: 'me', assignee_name: 'Sam Fixer' })).toBe('You')
  })

  it('says Assigned, never Unassigned, when there is an assignee without a name', () => {
    expect(label({ assignee_user_id: 'gone' })).toBe('Assigned')
    expect(label({ assignee_group_id: 'gone' })).toBe('Assigned')
    expect(label({})).toBe('Unassigned')
  })
})
