/**
 * One code unlocks and confirms: an action started
 * from its own button while the session is read-only asks once, in its own
 * dialog, and sends the confirmation with the unlock.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const elevate = vi.fn()
vi.mock('../api/use-admin-session', () => ({
  adminElevate: (...a: unknown[]) => elevate(...a),
  useRefreshAdminSession: () => vi.fn(),
}))
vi.mock('../api/use-console-factors', () => ({
  useConsoleFactors: () => ({
    data: { totp_allowed: true, webauthn_enabled: false, authenticators: [] },
  }),
}))
const catalog: { data?: { roles: { key: string; permissions: string[] }[] }; error?: Error } = {}
const readRolesAgain = vi.fn()
vi.mock('../api/use-platform-roles', () => ({
  usePlatformRoles: () => ({ ...catalog, mutate: readRolesAgain }),
}))
const ROLES = {
  roles: [
    {
      key: 'platform_admin',
      permissions: [
        'platform.tenants.lifecycle',
        'platform.tenants.owner_bootstrap',
        'platform.settings.email.write',
      ],
    },
    { key: 'operator', permissions: ['platform.tenants.lifecycle'] },
  ],
}
vi.mock('../api/use-admin-organizations', async (orig) => ({
  ...(await orig<typeof import('../api/use-admin-organizations')>()),
  setOrganizationSuspended: vi.fn(),
  createOrganizationUser: vi.fn(),
}))
vi.mock('../api/use-email-settings', async (orig) => ({
  ...(await orig<typeof import('../api/use-email-settings')>()),
  saveEmailSettings: vi.fn(),
}))
let current: AdminIdentity | null = null
vi.mock('../components/admin-console-shell', () => ({
  useAdminOrNull: () => current,
  useAdmin: () => current,
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

import { createOrganizationUser, setOrganizationSuspended } from '../api/use-admin-organizations'
import { saveEmailSettings } from '../api/use-email-settings'
import { CreateFirstOwnerDialog } from '../components/create-first-owner-dialog'
import { EmailSettingsForm } from '../components/email-settings-form'
import { OrganizationSuspensionAction } from '../components/organization-suspension'
import type { AdminIdentity, AdminOrganization } from '../types'

const CODE = 'Code from your authenticator app'
const HINT = 'This code unlocks editing for 30 minutes and confirms this action.'
const REASON = 'Abuse report 12: phishing pages'
const PERMS = [
  'platform.tenants.lifecycle',
  'platform.tenants.owner_bootstrap',
  'platform.settings.email.write',
]

const locked: AdminIdentity = {
  id: '1',
  email: 'root@example.com',
  name: 'Root',
  role: 'readonly',
  max_role: 'super_admin',
  roles: ['platform_viewer', 'platform_admin', 'operator'],
  permissions: [],
  max_permissions: PERMS,
}
const unlocked: AdminIdentity = { ...locked, permissions: PERMS, elevated_until: '2027-01-01' }

const org = { id: 'o1', name: 'Acme', status: 'active' } as AdminOrganization

beforeEach(() => {
  vi.clearAllMocks()
  catalog.data = ROLES
  catalog.error = undefined
  elevate.mockResolvedValue({ role: 'operator', elevated_until: '2027-01-01' })
  vi.mocked(setOrganizationSuspended).mockResolvedValue({ status: 'suspended' })
})

/** At least 128 bits, as hex. */
const NONCE = expect.stringMatching(/^[0-9a-f]{32,128}$/)
const sentNonce = () => elevate.mock.calls[0][4].nonce as string

async function openSuspend(admin: AdminIdentity) {
  const user = userEvent.setup()
  current = admin
  render(<OrganizationSuspensionAction org={org} onDone={() => {}} />)
  await user.click(screen.getByRole('button', { name: 'Suspend organization' }))
  return user
}
const submit = () => screen.getAllByRole('button', { name: 'Suspend organization' }).at(-1)!

describe('unlock and confirm', () => {
  it('suspends from a read-only session with one typed reason and one code', async () => {
    const user = await openSuspend(locked)
    const reason = screen.getByLabelText(/^reason$/i)
    // The organization reads this reason: it is never filled.
    expect(reason).toHaveValue('')
    expect(screen.getByText(HINT, { exact: false })).toBeInTheDocument()
    await user.type(reason, REASON)
    expect(submit()).toBeDisabled()
    await user.type(screen.getByLabelText(CODE), '123456')
    await user.click(submit())
    await waitFor(() => expect(setOrganizationSuspended).toHaveBeenCalled())
    // The smallest role that holds the permission.
    expect(elevate).toHaveBeenCalledWith(
      'operator',
      30,
      REASON,
      '123456',
      { action: 'organization.suspend', target: 'o1', nonce: NONCE },
      expect.any(String)
    )
    // The action is sent with the value the unlock carried.
    expect(setOrganizationSuspended).toHaveBeenCalledWith('o1', true, REASON, sentNonce())
    expect(elevate.mock.invocationCallOrder[0]).toBeLessThan(
      vi.mocked(setOrganizationSuspended).mock.invocationCallOrder[0]
    )
  })

  it('does nothing more when the code is refused', async () => {
    elevate.mockRejectedValueOnce(new Error('Invalid code'))
    const user = await openSuspend(locked)
    await user.type(screen.getByLabelText(/^reason$/i), REASON)
    await user.type(screen.getByLabelText(CODE), '000000')
    await user.click(submit())
    expect(await screen.findByText('The action failed. Try again.')).toBeInTheDocument()
    expect(setOrganizationSuspended).not.toHaveBeenCalled()
    expect(screen.getByLabelText(/^reason$/i)).toHaveValue(REASON)
    expect(screen.getByLabelText(CODE)).toHaveValue('')
  })

  it('unlocks no role while the role list cannot be read, and offers to read it again', async () => {
    catalog.data = undefined
    catalog.error = new Error('down')
    const user = await openSuspend(locked)
    await user.type(screen.getByLabelText(/^reason$/i), REASON)
    await user.type(screen.getByLabelText(CODE), '123456')
    expect(submit()).toBeDisabled()
    expect(screen.getByRole('alert')).toHaveTextContent('The roles could not be read.')
    await user.click(screen.getByRole('button', { name: 'Try again' }))
    expect(readRolesAgain).toHaveBeenCalled()
    await user.click(submit())
    expect(elevate).not.toHaveBeenCalled()
    expect(setOrganizationSuspended).not.toHaveBeenCalled()
  })

  it('sends the action again with the same value when it failed after the unlock', async () => {
    vi.mocked(setOrganizationSuspended).mockRejectedValueOnce(new Error('down'))
    const user = await openSuspend(locked)
    await user.type(screen.getByLabelText(/^reason$/i), REASON)
    await user.type(screen.getByLabelText(CODE), '123456')
    await user.click(submit())
    expect(await screen.findByText('The action failed. Try again.')).toBeInTheDocument()
    await user.click(submit())
    await waitFor(() => expect(setOrganizationSuspended).toHaveBeenCalledTimes(2))
    expect(elevate).toHaveBeenCalledTimes(1)
    expect(vi.mocked(setOrganizationSuspended).mock.calls[1][3]).toBe(sentNonce())
  })

  it('makes a new value for every dialog', async () => {
    const user = await openSuspend(locked)
    for (let i = 0; i < 2; i++) {
      if (i > 0) await user.click(screen.getByRole('button', { name: 'Suspend organization' }))
      await user.type(screen.getByLabelText(/^reason$/i), REASON)
      await user.type(screen.getByLabelText(CODE), '123456')
      await user.click(submit())
      await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    }
    expect(elevate.mock.calls[0][4].nonce).not.toBe(elevate.mock.calls[1][4].nonce)
  })

  it('leaves an unlocked session as it was', async () => {
    const user = await openSuspend(unlocked)
    expect(screen.queryByLabelText(CODE)).toBeNull()
    await user.type(screen.getByLabelText(/^reason$/i), REASON)
    await user.click(submit())
    await waitFor(() =>
      expect(setOrganizationSuspended).toHaveBeenCalledWith('o1', true, REASON, undefined)
    )
    expect(elevate).not.toHaveBeenCalled()
  })

  it('creates the first owner with the reason filled from the action', async () => {
    vi.mocked(createOrganizationUser).mockResolvedValue({
      user: { id: 'u1', email: 'o@example.com', name: 'O' },
    } as never)
    const user = userEvent.setup()
    current = locked
    render(<CreateFirstOwnerDialog tenantId="o1" orgName="Acme" onCreated={() => {}} />)
    await user.click(screen.getByRole('button', { name: 'Create first owner' }))
    expect(screen.getByLabelText(/^reason$/i)).toHaveValue('Create the first owner of Acme')
    await user.type(screen.getByLabelText('Name'), 'Owner')
    await user.type(screen.getByLabelText('Email'), 'o@example.com')
    await user.type(screen.getByLabelText(CODE), '123456')
    await user.click(screen.getByRole('button', { name: 'Create owner' }))
    await waitFor(() => expect(createOrganizationUser).toHaveBeenCalled())
    expect(elevate).toHaveBeenCalledWith(
      expect.any(String),
      30,
      'Create the first owner of Acme',
      '123456',
      { action: 'organization.owner_create', target: 'o1', nonce: NONCE },
      'Create first owner'
    )
    expect(vi.mocked(createOrganizationUser).mock.calls[0][2]).toBe(sentNonce())
  })

  it('saves the email settings from a read-only session', async () => {
    const stored = {
      enabled: true,
      host: 'smtp.example.com',
      port: 587,
      username: 'mailer',
      password_set: true,
      from: 'noreply@example.com',
      from_name: 'OpenCTEM',
      starttls: true,
      version: 3,
    }
    vi.mocked(saveEmailSettings).mockResolvedValue(stored)
    const user = userEvent.setup()
    current = locked
    render(<EmailSettingsForm settings={stored} canEdit={false} onSaved={() => {}} />)
    // A test email needs the unlock that has not happened yet.
    expect(screen.queryByRole('button', { name: 'Send test' })).toBeNull()
    await user.clear(screen.getByLabelText('SMTP server'))
    await user.type(screen.getByLabelText('SMTP server'), 'smtp2.example.com')
    await user.click(screen.getByRole('button', { name: 'Save changes' }))
    await user.type(screen.getByLabelText(CODE), '123456')
    await user.click(screen.getByRole('button', { name: 'Confirm' }))
    await waitFor(() => expect(saveEmailSettings).toHaveBeenCalled())
    expect(elevate).toHaveBeenCalledWith(
      expect.any(String),
      30,
      expect.any(String),
      '123456',
      { action: 'settings.email', target: 'settings', nonce: NONCE },
      'Change the platform email settings'
    )
    expect(vi.mocked(saveEmailSettings).mock.calls[0][1]).toBe(sentNonce())
  })
})
