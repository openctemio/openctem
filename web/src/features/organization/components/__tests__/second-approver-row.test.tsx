/**
 * The "second person for high-risk automations and AI knowledge" switch:
 * off by default, the owner turns it on through the security settings, and
 * anyone else sees it read-only.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const state = vi.hoisted(() => ({ owner: true, on: false }))
const update = vi.hoisted(() => vi.fn())
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => ({ currentTenant: { id: 't1' } }) }))
vi.mock('@/lib/permissions', async (orig) => {
  const actual = await orig<typeof import('@/lib/permissions')>()
  return { ...actual, usePermissions: () => ({ isOwner: () => state.owner, can: () => true }) }
})
vi.mock('../../api/use-tenant-settings', () => ({
  useTenantSettings: () => ({
    settings: { security: { high_risk_second_approver: state.on } },
    mutate: vi.fn(),
  }),
  useUpdateSecuritySettings: () => ({ updateSecuritySettings: update, isUpdating: false }),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const { SecondApproverRow } = await import('../second-approver-row')

beforeEach(() => {
  update.mockReset().mockResolvedValue({ security: { high_risk_second_approver: true } })
  state.owner = true
  state.on = false
})

describe('SecondApproverRow', () => {
  it('starts off and lets the owner turn it on', async () => {
    state.owner = true
    state.on = false
    render(<SecondApproverRow />)
    const sw = screen.getByRole('switch', { name: /need a second person/i })
    expect(sw).not.toBeChecked()
    await userEvent.click(sw)
    await waitFor(() => expect(update).toHaveBeenCalledWith({ high_risk_second_approver: true }))
  })

  it('is read-only for anyone but the owner', () => {
    state.owner = false
    state.on = true
    render(<SecondApproverRow />)
    expect(screen.getByRole('switch', { name: /need a second person/i })).toBeDisabled()
    expect(screen.getByText('Only the organization owner can change this.')).toBeInTheDocument()
  })
})
