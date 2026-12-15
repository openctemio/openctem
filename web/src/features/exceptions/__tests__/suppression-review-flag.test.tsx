import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { SuppressionDetailSheet } from '../components/suppression-detail-sheet'
import type { SuppressionRule } from '../types'

let canApprove = true
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  useHasPermission: () => canApprove,
}))

const rule = {
  id: 'r1',
  tenant_id: 't1',
  name: 'legacy rule',
  suppression_type: 'false_positive',
  rule_id: 'go.legacy',
  status: 'approved',
  requested_by: 'u1',
  requested_at: '2026-01-01T00:00:00Z',
  expires_at: '2027-01-13T00:00:00Z',
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
  review_flagged_at: '2026-10-15T00:00:00Z',
  review_reason: 'no_end_date',
} as SuppressionRule

describe('suppression review flag', () => {
  it('lets an approver mark a flagged rule as reviewed', async () => {
    canApprove = true
    const onReviewed = vi.fn()
    render(
      <SuppressionDetailSheet rule={rule} open onOpenChange={() => {}} onReviewed={onReviewed} />
    )
    expect(screen.getByText('Review this exception')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: /Mark as reviewed/ }))
    expect(onReviewed).toHaveBeenCalledWith(rule)
  })

  it('offers no button without the approve permission', () => {
    canApprove = false
    render(<SuppressionDetailSheet rule={rule} open onOpenChange={() => {}} onReviewed={vi.fn()} />)
    expect(screen.queryByRole('button', { name: /Mark as reviewed/ })).toBeNull()
  })
})

// UX-117: an approver the policy refuses (the owner of the matched asset, the
// requester) sees Approve disabled with the reason before any confirmation.
describe('approve refused by the policy', () => {
  const pending = { ...rule, status: 'pending', review_flagged_at: null } as SuppressionRule
  it('disables Approve and says why', () => {
    canApprove = true
    const onApprove = vi.fn()
    render(
      <SuppressionDetailSheet
        rule={pending}
        open
        onOpenChange={() => {}}
        onApprove={onApprove}
        approvalRefusal={{ code: 'APPROVER_NOT_ELIGIBLE', reason: 'asset_owner' }}
      />
    )
    const approve = screen.getByRole('button', { name: /^Approve/ })
    expect(approve).toBeDisabled()
    expect(approve).toHaveAccessibleDescription(
      'You own the asset this request is about, so another person must approve it.'
    )
    expect(screen.getByText('You cannot approve this exception')).toBeInTheDocument()
  })

  it('keeps Approve enabled when the policy lets the viewer approve', () => {
    canApprove = true
    render(
      <SuppressionDetailSheet rule={pending} open onOpenChange={() => {}} onApprove={vi.fn()} />
    )
    expect(screen.getByRole('button', { name: /^Approve/ })).toBeEnabled()
    expect(screen.queryByText('You cannot approve this exception')).toBeNull()
  })
})
