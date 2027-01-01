import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { SuppressionDetailSheet } from '../components/suppression-detail-sheet'
import { SuppressionFormDialog } from '../components/suppression-form-dialog'
import type { SuppressionRule } from '../types'

const update = vi.fn()
vi.mock('../api/use-suppressions-api', () => ({
  useCreateSuppression: () => ({ trigger: vi.fn(), isMutating: false }),
  useUpdateSuppression: () => ({ trigger: update, isMutating: false }),
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  useHasPermission: () => true,
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const rule = {
  id: 'r1',
  tenant_id: 't1',
  name: 'stored earlier',
  suppression_type: 'false_positive',
  rule_id: '*',
  status: 'approved',
  requested_by: 'u1',
  requested_at: '2026-01-01T00:00:00Z',
  // An end the form accepts: at most 365 days ahead.
  expires_at: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString(),
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
  covers_everything: true,
} as SuppressionRule

describe('an exception that covers everything', () => {
  // Braces: a function that beforeEach returns is called as its cleanup.
  beforeEach(() => {
    update.mockReset()
  })

  it('says so in the detail, and only there where it is true', () => {
    const { unmount } = render(<SuppressionDetailSheet rule={rule} open onOpenChange={() => {}} />)
    expect(screen.getByText('This exception covers everything')).toBeInTheDocument()
    unmount()
    render(
      <SuppressionDetailSheet
        rule={{ ...rule, rule_id: 'semgrep.*', covers_everything: undefined }}
        open
        onOpenChange={() => {}}
      />
    )
    expect(screen.queryByText('This exception covers everything')).toBeNull()
  })

  it('shows the refusal under the criteria until they change', async () => {
    update.mockRejectedValue(
      new Error('the rule would cover every finding: name a rule ID, a path or an asset')
    )
    render(
      <SuppressionFormDialog open onOpenChange={() => {}} rule={{ ...rule, status: 'pending' }} />
    )
    await userEvent.click(screen.getByRole('button', { name: /save/i }))
    const field = screen.getByLabelText('Rule ID')
    expect(field).toHaveAccessibleDescription(
      'This would cover every finding. Name a rule ID or a path.'
    )
    await userEvent.type(field, 'x')
    expect(field).not.toHaveAccessibleDescription(/cover every finding/)
  })
})
