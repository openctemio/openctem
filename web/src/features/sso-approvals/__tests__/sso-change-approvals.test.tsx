import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

import { SSOChangeApprovals } from '../components/sso-change-approvals'

const state = vi.hoisted(() => ({ data: {} as Record<string, unknown> }))
vi.mock('../api/use-sso-changes', async (orig) => ({
  ...(await orig<typeof import('../api/use-sso-changes')>()),
  useSSOChanges: () => ({ data: state.data, error: undefined, isLoading: false, mutate: vi.fn() }),
}))
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => ({ currentTenant: { id: 't1' } }) }))

const sso = vi.hoisted(() => ({ setup: undefined as Record<string, unknown> | undefined }))
vi.mock('@/features/organization-sso/api/use-organization-sso', () => ({
  useOrganizationSSO: () => ({ data: sso.setup ? { setup: sso.setup } : undefined }),
}))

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
    // On its own line, not at the end of the explanation.
    expect(screen.getByText('Reason: the directory was taken over')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Approve' })).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Reject' })).toBeEnabled()
  })

  it('says so with nothing to approve', () => {
    state.data = { changes: [], lock }
    render(<SSOChangeApprovals canDecide />)
    expect(screen.getByText('Locked by your platform administrator')).toBeInTheDocument()
  })

  it('says that people who leave are not removed meanwhile', () => {
    render(<SSOChangeApprovals canDecide />)
    expect(
      screen.getByText(/People who leave are not removed automatically while sign-in is locked\./)
    ).toBeInTheDocument()
  })

  it('is silent otherwise', () => {
    state.data = { changes: [change] }
    render(<SSOChangeApprovals canDecide />)
    expect(screen.queryByText('Locked by your platform administrator')).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Approve' })).toBeEnabled()
  })
})

describe('Sign-in changes that were closed with their connection', () => {
  const closed = (closed_reason: string) => ({
    ...change,
    status: 'superseded',
    decided_at: '2026-12-29T08:00:00Z',
    closed_reason,
  })

  it.each([
    ['connection_turned_off', /because the connection was turned off/],
    ['connection_removed', /because the connection was removed/],
  ])('says why (%s), with nothing to decide', (reason, text) => {
    state.data = { changes: [], closed: [closed(reason)] }
    render(<SSOChangeApprovals canDecide />)
    expect(screen.getByText('Microsoft on')).toBeInTheDocument()
    expect(screen.getByText(text)).toBeInTheDocument()
    expect(screen.queryByRole('button')).not.toBeInTheDocument()
    expect(screen.queryByText('Nothing to approve')).not.toBeInTheDocument()
  })
})

describe('A turned-off connection, when an owner may set it up', () => {
  beforeEach(() => {
    state.data = {
      changes: [],
      closed: [{ ...change, status: 'superseded', closed_reason: 'connection_turned_off' }],
    }
    sso.setup = undefined
  })

  it('points to preparing it again', () => {
    sso.setup = { allowed: true, reason: null, locked: null }
    render(<SSOChangeApprovals canDecide />)
    expect(screen.getByText(/Prepare and test it again to turn it on\./)).toBeInTheDocument()
    expect(screen.queryByText(/ask your platform administrator/)).not.toBeInTheDocument()
  })

  it.each([
    ['set by the platform', { allowed: false, reason: 'set_by_platform', locked: null }],
    ['locked', { allowed: true, reason: null, locked: { at: lock.at, reason: 'x' } }],
  ])('keeps asking the platform administrator when %s', (_why, setup) => {
    sso.setup = setup
    render(<SSOChangeApprovals canDecide />)
    expect(screen.getByText(/ask your platform administrator/)).toBeInTheDocument()
  })
})

describe('What a sign-in change does', () => {
  const full = {
    ...change,
    payload: {
      client_secret_changed: true,
      target_provider: 'entra_id',
      target_name: 'Example Corp sign-in',
    },
  }
  const sentence =
    'Change the Microsoft Entra ID identity provider "Example Corp sign-in" (client secret)'

  it.each([
    ['waiting', { changes: [full] }],
    ['closed', { changes: [], closed: [{ ...full, status: 'superseded' }] }],
  ])('is worded by the page while it is %s', (_state, data) => {
    state.data = data
    render(<SSOChangeApprovals canDecide />)
    expect(screen.getByText(sentence)).toBeInTheDocument()
    expect(screen.queryByText('Microsoft on')).not.toBeInTheDocument()
  })
})
