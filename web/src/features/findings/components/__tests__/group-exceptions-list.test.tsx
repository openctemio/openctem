/**
 * The group exceptions list names who asked for each group (UX-043), the
 * same way as the finding requests list: "You", a current member's name, or
 * "Former member" when the server names nobody.
 */

import { describe, it, expect, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import { GroupExceptionsPanel } from '../group-exceptions-panel'

const row = (over: Record<string, unknown>) => ({
  source_type: 'selection',
  source_id: 's-1',
  source_title: '1 finding',
  requested_status: 'false_positive',
  closure_reason: 'false_positive',
  justification: 'checked',
  tier: 'peer',
  risk_class: 'low',
  approvals_required: 1,
  approvals_collected: 0,
  status: 'pending',
  decide_by: '2026-12-20T00:00:00Z',
  member_count: 1,
  created_at: '2026-12-10T00:00:00Z',
  ...over,
})

vi.mock('../../api/use-approval-batches', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../api/use-approval-batches')>()),
  approvalBatchApi: {},
  useApprovalBatch: () => ({ data: null, error: null, isLoading: false, mutate: vi.fn() }),
  useApprovalBatches: () => ({
    data: {
      data: [
        row({ id: 'b-1', requested_by: 'u-lan', requested_by_name: 'Lan Requester' }),
        row({ id: 'b-2', source_id: 's-2', requested_by: 'me' }),
        row({ id: 'b-3', source_id: 's-3', requested_by: 'u-gone' }),
      ],
      total: 3,
    },
    isLoading: false,
    isValidating: false,
    error: null,
    mutate: vi.fn(),
  }),
}))

vi.mock('@/lib/permissions', () => ({
  Can: ({ children }: { children: React.ReactNode }) => children,
  Permission: { FindingsApprove: 'findings:approve', FindingsWrite: 'findings:write' },
  usePermissions: () => ({ can: () => true }),
}))

describe('GroupExceptionsPanel requester column', () => {
  it('names the requester of each group', () => {
    render(
      <GroupExceptionsPanel
        pagination={{ pageIndex: 0, pageSize: 20 }}
        onPaginationChange={() => {}}
        currentUserId="me"
        openId={null}
        onOpenChange={() => {}}
      />
    )
    expect(screen.getAllByText('Requester').length).toBeGreaterThan(0)
    expect(screen.getAllByText('Lan Requester').length).toBeGreaterThan(0)
    expect(screen.getAllByText('You').length).toBeGreaterThan(0)
    expect(screen.getAllByText('Former member').length).toBeGreaterThan(0)
  })
})
