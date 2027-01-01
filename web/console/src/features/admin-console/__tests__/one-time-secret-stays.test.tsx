import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { useState } from 'react'
import { SWRConfig } from 'swr'

// A secret the server shows once stays on screen until the administrator
// closes it, also when the action that made it removes its own button.

const mocks = vi.hoisted(() => ({
  admin: null as Record<string, unknown> | null,
  nextAdmin: null as Record<string, unknown> | null,
  rows: [] as unknown[],
}))

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('next/navigation', () => ({
  usePathname: () => '/organizations',
  useRouter: () => ({ replace: vi.fn(), push: vi.fn() }),
}))
vi.mock('../api/use-admin-session', async () => {
  const { useState } = await import('react')
  return {
    useAdminSession: () => {
      const [, setReads] = useState(0)
      return {
        admin: mocks.admin,
        isLoading: false,
        error: undefined,
        mutate: async () => {
          mocks.admin = mocks.nextAdmin
          setReads((n) => n + 1)
        },
      }
    },
    adminLogout: vi.fn(),
    useRefreshAdminSession: () => vi.fn(),
  }
})
vi.mock('@/features/auth/actions/local-auth-actions', () => ({ localLogoutAction: vi.fn() }))
vi.mock('../api/use-admin-organizations', () => ({
  createOrganizationUser: vi.fn(),
  issueOwnerSetupLink: vi.fn(),
  changePendingOwnerEmail: vi.fn(),
  useOrganizationUsers: vi.fn(),
  resendOwnerInvitation: vi.fn(),
  cancelOwnerInvitation: vi.fn(),
}))

import { createOrganizationUser, useOrganizationUsers } from '../api/use-admin-organizations'
import { OrganizationUsersSection } from '../components/organization-users-section'
import { AdminConsoleShell } from '../components/admin-console-shell'
import type { AdminOwnerInvitation } from '../types'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const LINK = 'https://app.example.com/set-password#token=one-time'

const OWNER = {
  user_id: 'u1',
  email: 'new@example.com',
  name: 'New Owner',
  role: 'owner',
  status: 'active',
  pending_setup: true,
  joined_at: '2026-10-01T00:00:00Z',
}

const CREATED = {
  user: { id: 'u1', email: 'new@example.com', name: 'New Owner' },
  membership_id: 'm1',
  role: 'owner',
  email_sent: false,
  setup_token: 'one-time',
  setup_url: LINK,
  setup_expires_at: '2099-01-01T00:00:00Z',
}

const INVITATION: AdminOwnerInvitation = {
  status: 'pending',
  invitee_email: 'person@example.com',
  send_count: 0,
  resends_left: 5,
  expires_at: '2099-01-01T00:00:00Z',
  created_at: '2026-01-01T00:00:00Z',
  accept_url: 'https://app.example.com/ownership-invitations',
}

describe('first owner link', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    mocks.rows = []
    // The list reads again after a change, as SWR does.
    vi.mocked(useOrganizationUsers).mockImplementation(function useList() {
      const [rows, setRows] = useState(mocks.rows)
      return {
        data: { data: rows, total: rows.length, by_role: { owner: rows.length } },
        error: undefined,
        isLoading: false,
        mutate: async () => setRows(mocks.rows),
      } as unknown as ReturnType<typeof useOrganizationUsers>
    })
    vi.mocked(createOrganizationUser).mockImplementation(async () => {
      mocks.rows = [OWNER]
      return CREATED
    })
  })

  async function fill(user: ReturnType<typeof userEvent.setup>, submit: RegExp) {
    await user.type(screen.getByLabelText('Name'), 'New Owner')
    await user.type(screen.getByLabelText('Email'), 'new@example.com')
    await user.click(screen.getByRole('button', { name: submit }))
  }

  async function staysUntilDone(user: ReturnType<typeof userEvent.setup>) {
    // The list now has the owner, so the button that opened the dialog is gone.
    expect((await screen.findAllByText('new@example.com')).length).toBeGreaterThan(0)
    expect(await screen.findByTestId('setup-link')).toHaveTextContent(LINK)
    await user.click(screen.getByRole('button', { name: 'Done' }))
    await waitFor(() => expect(screen.queryByTestId('setup-link')).not.toBeInTheDocument())
    expect(createOrganizationUser).toHaveBeenCalledTimes(1)
  }

  it('stays after the list has its owner, until Done', async () => {
    const user = userEvent.setup()
    render(
      <OrganizationUsersSection
        tenantId="t1"
        orgName="Example Org"
        canManage
        emailDelivery={false}
      />
    )
    await user.click(screen.getByRole('button', { name: /create first owner/i }))
    await fill(user, /^create owner$/i)
    await staysUntilDone(user)
    expect(screen.queryByRole('button', { name: /create first owner/i })).not.toBeInTheDocument()
  })

  it('stays when a new invitee replaces the pending invitation', async () => {
    const user = userEvent.setup()
    function Page() {
      const [invitation, setInvitation] = useState<AdminOwnerInvitation | undefined>(INVITATION)
      return (
        <OrganizationUsersSection
          tenantId="t1"
          orgName="Example Org"
          canManage
          emailDelivery={false}
          ownerInvitation={invitation}
          onChanged={() => setInvitation(undefined)}
        />
      )
    }
    render(<Page />)
    await user.click(screen.getByRole('button', { name: /change invitee/i }))
    await fill(user, /^invite$/i)
    await staysUntilDone(user)
  })
})

describe('backup codes on the enrollment gate', () => {
  const json = (b: unknown) => new Response(JSON.stringify(b), { status: 200 })
  let codesLeft = 0

  beforeEach(() => {
    codesLeft = 0
    const held = {
      id: 'a1',
      email: 'ops@example.com',
      name: 'Ops',
      role: 'ops_admin',
      factor_enrollment_required: true,
    }
    mocks.admin = held
    mocks.nextAdmin = held
    const key = (id: string) => ({
      id,
      name: id,
      transports: ['usb'],
      synced: false,
      sync_capable: false,
      created_at: '2026-10-01T00:00:00Z',
    })
    vi.stubGlobal(
      'fetch',
      vi.fn((url: string, init?: RequestInit) => {
        if (url.endsWith('/auth/recovery-codes') && init?.method === 'POST') {
          // The codes were the last thing missing.
          codesLeft = 2
          mocks.nextAdmin = { ...held, factor_enrollment_required: false }
          return Promise.resolve(json({ codes: ['aaaa-bbbb-cccc', 'dddd-eeee-ffff'] }))
        }
        if (url.endsWith('/auth/factors'))
          return Promise.resolve(
            json({
              webauthn_enabled: true,
              authenticators: [key('k1'), key('k2')],
              recovery_codes_left: codesLeft,
              totp_enabled: true,
              totp_allowed: true,
              require_webauthn: true,
              enrollment_required: codesLeft === 0,
              min_authenticators: 2,
              max_authenticators: 10,
            })
          )
        return Promise.resolve(json({}))
      })
    )
    vi.stubGlobal('PublicKeyCredential', function PublicKeyCredential() {})
  })
  afterEach(() => vi.unstubAllGlobals())

  it('stay until acknowledged, then the console opens', async () => {
    const user = userEvent.setup()
    render(
      <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
        <AdminConsoleShell>
          <p>console page</p>
        </AdminConsoleShell>
      </SWRConfig>
    )
    await user.click(await screen.findByRole('button', { name: 'Generate backup codes' }))
    const dialog = await screen.findByRole('dialog')
    await waitFor(() => expect(mocks.admin?.factor_enrollment_required).toBe(false))
    expect(within(dialog).getByText('aaaa-bbbb-cccc')).toBeInTheDocument()
    expect(screen.getByText('aaaa-bbbb-cccc')).toBeInTheDocument()
    expect(screen.queryByText('console page')).not.toBeInTheDocument()
    await user.click(screen.getByRole('checkbox'))
    await user.click(screen.getByRole('button', { name: 'Done' }))
    expect(await screen.findByText('console page')).toBeInTheDocument()
    expect(screen.queryByText('aaaa-bbbb-cccc')).not.toBeInTheDocument()
  })
})
