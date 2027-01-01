import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'

import type { OrganizationSSO, OrganizationSSORemoval } from '../../types'

let owner = true
let data: OrganizationSSO
let removal: OrganizationSSORemoval
let loadError: Error | undefined
const disconnect = vi.fn()

vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', name: 'Example Corp' } }),
}))
vi.mock('@/lib/permissions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/permissions')>()),
  useCanMutate: () => owner,
  usePermissions: () => ({ isOwner: () => owner, isAtLeast: () => true }),
}))
vi.mock('../../api/use-organization-sso', () => ({
  useOrganizationSSO: () => ({
    data: loadError ? undefined : data,
    error: loadError,
    isLoading: false,
    mutate: vi.fn(),
  }),
  useSSORemoval: () => ({ data: removal }),
  disconnectSSO: (...args: unknown[]) => disconnect(...args),
}))
vi.mock('swr', () => ({ default: () => ({ data: { method: 'totp', window_seconds: 600 } }) }))

import { OrganizationSSOSection } from '../organization-sso-section'

const connection = {
  id: 'c1',
  provider: 'entra_id',
  name: 'Typed by an administrator',
  directory_id: 'd',
  client_id: 'a',
  domains: ['example.com'],
  on: true,
  set_by: 'platform' as const,
  can_sign_in: 31,
  members: 42,
  client_secret_expires_on: null,
}

beforeEach(() => {
  owner = true
  loadError = undefined
  disconnect.mockReset().mockResolvedValue({ signed_out: 3, own_session_ended: false })
  data = {
    setup: { allowed: true, reason: null, locked: null },
    sso_required: false,
    connections: [connection],
    drafts: [],
    return_addresses: { entra_id: '', google_workspace: '' },
  }
  removal = {
    provider: 'entra_id',
    can_sign_in: 31,
    members: 42,
    may_lose_access: 7,
    ends_own_session: true,
  }
})

const button = () => screen.queryByRole('button', { name: 'Disconnect example.com' })

describe('OrganizationSSOSection', () => {
  it('shows the connection and lets an owner disconnect it', () => {
    render(<OrganizationSSOSection />)
    expect(screen.getByText('Microsoft', { selector: 'span' })).toBeInTheDocument()
    expect(
      screen.getByText('example.com. 31 of 42 people can sign in this way.')
    ).toBeInTheDocument()
    expect(button()).toBeInTheDocument()
  })

  it('gives an administrator no button', () => {
    owner = false
    render(<OrganizationSSOSection />)
    expect(screen.getByText('Microsoft', { selector: 'span' })).toBeInTheDocument()
    expect(button()).toBeNull()
  })

  it('is read only when the platform administrator sets sign-in', () => {
    data.setup = { allowed: false, reason: 'set_by_platform', locked: null }
    render(<OrganizationSSOSection />)
    expect(screen.getByText(/Set by your platform administrator/)).toBeInTheDocument()
    expect(button()).toBeNull()
  })

  it('offers Remove while locked and says why', () => {
    data.setup = {
      allowed: false,
      reason: 'locked',
      locked: { at: '2026-12-28T14:05:00Z', reason: 'Suspected takeover' },
    }
    render(<OrganizationSSOSection />)
    expect(screen.getByText(/Reason: Suspected takeover/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Remove example.com' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Check mine' })).toHaveAttribute(
      'href',
      '/account/security'
    )
  })

  it('explains the last connection instead of asking for a code', () => {
    data.sso_required = true
    render(<OrganizationSSOSection />)
    fireEvent.click(button()!)
    expect(screen.getByText('Turn off "Require single sign-on" first')).toBeInTheDocument()
    expect(screen.queryByRole('textbox')).toBeNull()
  })

  it('says there is no connection yet, and who adds one where no setup is allowed', () => {
    data.setup = { allowed: false, reason: 'set_by_platform', locked: null }
    data.connections = []
    render(<OrganizationSSOSection />)
    expect(screen.getByText('No connection yet.')).toBeInTheDocument()
    expect(screen.getByText('To add one, contact your platform administrator.')).toBeInTheDocument()
    expect(button()).toBeNull()
  })

  it('says the read failed and offers a retry, never "no connection"', () => {
    loadError = new Error('boom')
    render(<OrganizationSSOSection />)
    expect(screen.getByRole('alert')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument()
    expect(screen.queryByText('No connection yet.')).toBeNull()
  })

  it('says who is affected and sends the code only on Disconnect', async () => {
    render(<OrganizationSSOSection />)
    fireEvent.click(button()!)
    expect(screen.getByText('31 of 42 people')).toBeInTheDocument()
    expect(screen.getByText('7 people')).toBeInTheDocument()
    expect(screen.getByText('You will be signed out too.')).toBeInTheDocument()

    fireEvent.change(screen.getByRole('textbox'), { target: { value: '123456' } })
    expect(disconnect).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('button', { name: 'Disconnect' }))
    await waitFor(() => expect(disconnect).toHaveBeenCalledWith('c1', { totp: '123456' }))
  })
})
