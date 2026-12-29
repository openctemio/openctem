import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

import { SSOChangeApprovals } from '../components/sso-change-approvals'

const state = vi.hoisted(() => ({ data: {} as Record<string, unknown> }))
vi.mock('../api/use-sso-changes', async (orig) => ({
  ...(await orig<typeof import('../api/use-sso-changes')>()),
  useSSOChanges: () => ({ data: state.data, error: undefined, isLoading: false, mutate: vi.fn() }),
}))
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => ({ currentTenant: { id: 't1' } }) }))

const change = {
  id: 'c1',
  kind: 'idp_update',
  status: 'pending',
  summary: 'Microsoft on',
  payload: {},
  requested_by: '',
  created_at: '2026-12-28T10:00:00Z',
  expires_at: '2027-01-04T10:00:00Z',
}
const lock = { at: '2026-12-28T14:05:00Z', reason: 'the directory was taken over' }

describe('Sign-in changes while the organization is locked', () => {
  beforeEach(() => {
    state.data = { changes: [change], lock }
  })

  it('says why, and offers rejecting but not approving', () => {
    render(<SSOChangeApprovals canDecide />)
    expect(screen.getByText('Locked by your platform administrator')).toBeInTheDocument()
    expect(screen.getByText(/the directory was taken over/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Approve' })).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Reject' })).toBeEnabled()
  })

  it('says so with nothing to approve', () => {
    state.data = { changes: [], lock }
    render(<SSOChangeApprovals canDecide />)
    expect(screen.getByText('Locked by your platform administrator')).toBeInTheDocument()
  })

  it('is silent otherwise', () => {
    state.data = { changes: [change] }
    render(<SSOChangeApprovals canDecide />)
    expect(screen.queryByText('Locked by your platform administrator')).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Approve' })).toBeEnabled()
  })
})
