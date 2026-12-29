import { afterEach, describe, expect, it, vi, beforeEach } from 'vitest'
import { act, fireEvent, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const update = vi.fn()
let canEdit = true
let owner = true
const settings: {
  general: object
  branding: object
  security: Record<string, unknown>
  etags: object
} = {
  general: {},
  branding: {},
  security: {
    mfa_required: true,
    mfa_required_for_admins: true,
    ip_whitelist: [],
    allowed_domains: [],
    email_verification_mode: 'auto',
    invitees: 'verified_domains',
    jit_requires_approval: true,
    require_sensor_local_policy_for_private_targets: true,
  },
  etags: {},
}

let impactState: {
  impact?: { connections: number; api_keys: number; people?: object }
  isError: boolean
} = { isError: false }
const refetchImpact = vi.fn()
let twoFactorStatus: object = {}

vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn() }) }))
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => ({ currentTenant: { id: 't1' } }) }))
vi.mock('@/lib/permissions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/permissions')>()),
  useCanMutate: () => canEdit,
  usePermissions: () => ({
    isOwner: () => owner,
    isAtLeast: () => true,
    isLoading: false,
  }),
}))
vi.mock('../../api/use-tenant-settings', () => ({
  useTenantSettings: () => ({ settings, isLoading: false, isError: false, mutate: vi.fn() }),
  useUpdateSecuritySettings: () => ({ updateSecuritySettings: update, isUpdating: false }),
  useTwoFactorImpact: () => ({ ...impactState, mutate: refetchImpact }),
}))
vi.mock('@/features/account/api/use-security', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/features/account/api/use-security')>()),
  useTwoFactorStatus: () => ({ status: twoFactorStatus, isLoading: false, mutate: vi.fn() }),
}))
vi.mock('@/features/account/components/two-factor-card', () => ({
  EnableTwoFactorDialog: ({ open, onClose }: { open: boolean; onClose: () => void }) =>
    open ? (
      <div>
        <p>own set-up</p>
        <button onClick={onClose}>finish set-up</button>
      </div>
    ) : null,
}))
vi.mock('@/features/auth/components/mfa-session-step', () => ({
  MfaSessionStep: () => <p>session set-up</p>,
}))
vi.mock('@/hooks/use-display-user', () => ({ useDisplayUser: () => ({ email: 'a@example.com' }) }))
vi.mock('../last-changed', () => ({ LastChanged: () => null }))
vi.mock('../personal-accounts-card', () => ({
  PersonalAccountsCard: () => <div id="personal-accounts" />,
}))
vi.mock('../domain-signup-policies', () => ({ DomainSignupPolicies: () => <p>domain rules</p> }))
vi.mock('../trusted-organizations', () => ({
  TrustedOrganizations: () => <div id="trusted-organizations">trusts</div>,
}))
vi.mock('@/features/sso-approvals/components/sso-change-approvals', () => ({
  SSOChangeApprovals: () => <p>sso changes list</p>,
}))
let ssoChanges: { id: string }[] = []
vi.mock('@/features/sso-approvals/api/use-sso-changes', () => ({
  useSSOChanges: () => ({ data: { changes: ssoChanges } }),
}))
vi.mock('@/features/sso/components/sso-managed-by-platform', () => ({
  SsoManagedNotice: () => null,
}))

import { ApiClientError } from '@/lib/api/error-handler'
import { SignInSettings, TAB_FIELDS, SIGN_IN_FIELDS } from '../sign-in-settings'

function open(search = '', hash = '') {
  window.history.replaceState(null, '', `/settings/sign-in${search ? `?${search}` : ''}${hash}`)
  return render(<SignInSettings />)
}

async function toTab(name: 'Sign-in' | 'Joining') {
  await userEvent.setup().click(screen.getByRole('tab', { name: new RegExp(`^${name}`) }))
}

describe('Settings › Sign-in', () => {
  beforeEach(() => {
    update.mockReset()
    update.mockResolvedValue(undefined)
    canEdit = true
    owner = true
    ssoChanges = []
  })

  it('splits the twelve fields between the two tabs, each exactly once', () => {
    const all = [...TAB_FIELDS['sign-in'], ...TAB_FIELDS.joining]
    expect(new Set(all).size).toBe(all.length)
    expect([...all].sort()).toEqual([...SIGN_IN_FIELDS].sort())
  })

  it('holds sign-in settings only: the sensor scan-job controls live on their own page', () => {
    open()
    expect(screen.getByLabelText('Require for everyone')).toBeInTheDocument()
    expect(screen.queryByText(/sensor-local policy/i)).toBeNull()
    expect(screen.getByRole('link', { name: 'Sensor job safety' })).toHaveAttribute(
      'href',
      '/settings/scanning/sensor-safety'
    )
  })

  it('lists the two-factor switches in the board order: administrators, everyone, SSO proof', () => {
    open()
    const ids = ['tenant-mfa-admins', 'tenant-mfa-required', 'tenant-sso-mfa-proof'].map(
      (id) => document.getElementById(id) as HTMLElement
    )
    for (let i = 1; i < ids.length; i++) {
      expect(
        ids[i - 1].compareDocumentPosition(ids[i]) & Node.DOCUMENT_POSITION_FOLLOWING
      ).toBeTruthy()
    }
  })

  it('shows the email verification mode by name only in its 36px field', () => {
    open()
    const field = document.getElementById('email-verification-mode') as HTMLElement
    expect(field).toHaveTextContent('Auto (recommended)')
    // The mode's hint is in the open list, not squeezed into the field.
    expect(field.textContent).toBe('Auto (recommended)')
  })

  it('shows two tabs, Sign-in first', () => {
    open()
    const tabs = within(screen.getByRole('tablist')).getAllByRole('tab')
    expect(tabs.map((t) => t.textContent)).toEqual(['Sign-in', 'Joining'])
    expect(tabs[0]).toHaveAttribute('aria-selected', 'true')
  })

  it('shows the platform two-factor floor and locks the switches below it', () => {
    const base = { ...settings.security }
    try {
      settings.security = {
        ...base,
        mfa_required: false,
        mfa_required_for_admins: true,
        platform_mfa_floor: 'admins',
      }
      const { unmount } = open()
      expect(screen.getByTestId('mfa-platform-floor')).toHaveTextContent(/privileged role/)
      expect(screen.getByLabelText('Require for owners and administrators')).toBeDisabled()
      expect(screen.getByLabelText('Require for everyone')).not.toBeDisabled()
      unmount()

      settings.security = {
        ...base,
        mfa_required: true,
        mfa_required_for_admins: true,
        platform_mfa_floor: 'everyone',
      }
      open()
      expect(screen.getByTestId('mfa-platform-floor')).toHaveTextContent(/every member/)
      expect(screen.getByLabelText('Require for everyone')).toBeDisabled()
    } finally {
      settings.security = base
    }
  })

  it('renders the search anchors of each tab', async () => {
    const { container } = open()
    for (const id of ['two-factor', 're-verification', 'email-verification', 'ip-allowlist']) {
      expect(container.querySelector(`#${id}`), id).not.toBeNull()
    }
    await toTab('Joining')
    for (const id of [
      'sso-member-approval',
      'allowed-domains',
      'invitations',
      'personal-accounts',
      'domains',
      'trusted-organizations',
      'sso-approvals',
    ]) {
      expect(container.querySelector(`#${id}`), id).not.toBeNull()
    }
  })

  it('opens the Joining tab for ?tab=domains and for a Joining anchor in the hash', async () => {
    const first = open('tab=domains')
    expect(screen.getByRole('tab', { name: 'Joining' })).toHaveAttribute('aria-selected', 'true')
    first.unmount()
    open('', '#allowed-domains')
    await act(async () => {
      await new Promise((r) => setTimeout(r, 5))
    })
    expect(screen.getByRole('tab', { name: 'Joining' })).toHaveAttribute('aria-selected', 'true')
    expect(screen.getByLabelText('Allowed email domains')).toBeInTheDocument()
  })

  it('confirms before saving a change that weakens sign-in, then saves only sign-in fields', async () => {
    open()
    expect(screen.queryByRole('region', { name: 'Unsaved changes' })).toBeNull()
    fireEvent.click(screen.getByLabelText('Require for everyone'))
    fireEvent.click(screen.getByRole('button', { name: /save changes/i }))
    expect(screen.getByText('Weaken sign-in security?')).toBeInTheDocument()
    expect(
      screen.getByText('Two-factor authentication is no longer required for everyone.')
    ).toBeInTheDocument()
    expect(update).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('button', { name: 'Save anyway' }))
    await vi.waitFor(() => expect(update).toHaveBeenCalledTimes(1))
    const body = update.mock.calls[0][0]
    expect(body.mfa_required).toBe(false)
    expect(body).not.toHaveProperty('allow_sensor_interactsh')
    expect(body).not.toHaveProperty('require_sensor_local_policy_for_private_targets')
  })

  it('each tab saves its own fields with the other tab at its saved values, and keeps the other tab unsaved', async () => {
    open()
    await toTab('Joining')
    // A Joining change: approval of new SSO members off.
    fireEvent.click(screen.getByLabelText('Approve new SSO members'))
    expect(screen.getByText('1 unsaved change')).toBeInTheDocument()
    await toTab('Sign-in')
    // The Joining change is kept and marked on its tab; the Sign-in tab has no bar.
    expect(screen.getByRole('tab', { name: /Joining/ })).toHaveTextContent('unsaved')
    expect(screen.queryByRole('region', { name: 'Unsaved changes' })).toBeNull()
    fireEvent.change(screen.getByLabelText('IP allowlist'), { target: { value: '10.0.0.0/8' } })
    fireEvent.click(screen.getByRole('button', { name: /save changes/i }))
    await vi.waitFor(() => expect(update).toHaveBeenCalledTimes(1))
    const body = update.mock.calls[0][0]
    expect(body.ip_whitelist).toEqual(['10.0.0.0/8'])
    // The unsaved Joining change is not sent with the Sign-in tab.
    expect(body.jit_requires_approval).toBe(true)
    expect(body.invitees).toBe('verified_domains')
    expect(Object.keys(body).sort()).toEqual([...SIGN_IN_FIELDS].sort())

    // Back on Joining, its change is still there and its bar saves it (a
    // weaker setting: confirmed first).
    await toTab('Joining')
    fireEvent.click(screen.getByRole('button', { name: /save changes/i }))
    expect(screen.getByText('New SSO members get access without approval.')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Save anyway' }))
    await vi.waitFor(() => expect(update).toHaveBeenCalledTimes(2))
    const second = update.mock.calls[1][0]
    expect(second.jit_requires_approval).toBe(false)
    // The saved value of the Sign-in field, not the edit (the mock never refreshes).
    expect(second.ip_whitelist).toEqual([])
  })

  it('Discard on one tab leaves the other tab alone', async () => {
    open()
    fireEvent.change(screen.getByLabelText('IP allowlist'), { target: { value: '10.0.0.0/8' } })
    await toTab('Joining')
    fireEvent.click(screen.getByLabelText('Approve new SSO members'))
    fireEvent.click(screen.getByRole('button', { name: 'Discard' }))
    expect(screen.getByLabelText('Approve new SSO members')).toBeChecked()
    await toTab('Sign-in')
    expect(screen.getByLabelText('IP allowlist')).toHaveValue('10.0.0.0/8')
  })

  it('tells an owner how many SSO changes wait, on the Joining tab', async () => {
    ssoChanges = [{ id: 'a' }, { id: 'b' }]
    open()
    expect(screen.queryByTestId('sso-changes-banner')).toBeNull()
    await toTab('Joining')
    expect(screen.getByTestId('sso-changes-banner')).toHaveTextContent(
      '2 SSO changes wait for your decision.'
    )
  })

  it('shows no SSO banner to an administrator (owners decide)', async () => {
    owner = false
    ssoChanges = [{ id: 'a' }]
    open()
    await toTab('Joining')
    expect(screen.queryByTestId('sso-changes-banner')).toBeNull()
  })

  it('is read-only with the reason for anyone but the owner', async () => {
    canEdit = false
    open()
    expect(
      screen.getByText('Only the organization owner can change these settings.')
    ).toBeInTheDocument()
    expect(screen.getByLabelText('Require for everyone')).toBeDisabled()
    await toTab('Joining')
    expect(screen.getByLabelText('Approve new SSO members')).toBeDisabled()
    expect(screen.getByLabelText('Allowed email domains')).toBeDisabled()
  })

  describe('a stricter two-factor rule', () => {
    const base = { ...settings.security }
    const people = {
      covered: 299,
      set_up: 73,
      by_provider: 12,
      to_do: 214,
      cannot: 3,
      you_to_do: false,
    }
    beforeEach(() => {
      settings.security = { ...base, mfa_required: false, mfa_required_for_admins: false }
      impactState = { impact: { connections: 6, api_keys: 4, people }, isError: false }
      twoFactorStatus = { supported: true, enabled: false }
      refetchImpact.mockReset()
    })
    afterEach(() => {
      settings.security = base
    })
    const click = (name: string | RegExp) =>
      userEvent.setup().click(screen.getByRole('button', { name }))
    /** Turns the rule on and presses Save: the dialog opens. */
    const ask = async (label = 'Require for everyone') => {
      const view = open()
      await userEvent.setup().click(screen.getByLabelText(label))
      await click(/^Save/)
      return { view, dialog: screen.getByRole('alertdialog') }
    }

    it('asks once, with the people it touches, and saves only after the answer', async () => {
      const { dialog } = await ask()
      expect(dialog).toHaveAccessibleName('Require two-factor for everyone?')
      expect(dialog).toHaveTextContent('214 of 299 people')
      expect(dialog).toHaveTextContent('12 people sign in through your identity provider.')
      expect(dialog).toHaveTextContent('3 of the 214. They have no password here')
      expect(dialog).toHaveTextContent('6 AI connections of members without two-factor end now.')
      expect(update).not.toHaveBeenCalled()
      await click('Require')
      await vi.waitFor(() => expect(update).toHaveBeenCalledTimes(1))
      expect(update.mock.calls[0][0]).toMatchObject({ mfa_required: true })
      expect(update.mock.calls[0][0]).not.toHaveProperty('revoke_api_keys_without_factor')
      await vi.waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull())
    })

    it('says nothing about it on the page itself, and Cancel keeps the change', async () => {
      open()
      await userEvent.setup().click(screen.getByLabelText('Require for everyone'))
      expect(screen.queryByText(/AI connections/)).toBeNull()
      await click(/^Save/)
      await click('Cancel')
      expect(update).not.toHaveBeenCalled()
      expect(screen.getByLabelText('Require for everyone')).toBeChecked()
    })

    it('opens the people who have to act in Members, in a new tab', async () => {
      await ask()
      const link = screen.getByRole('link', { name: 'See the people' })
      expect(link).toHaveAttribute(
        'href',
        '/settings/members?two_factor=to_do&rule=everyone&sso_require_mfa_evidence=false'
      )
      expect(link).toHaveAttribute('target', '_blank')
    })

    it('asks about owners and administrators when only they are covered', async () => {
      const { dialog } = await ask('Require for owners and administrators')
      expect(dialog).toHaveAccessibleName('Require two-factor for owners and administrators?')
      expect(screen.getByRole('link', { name: 'See the people' }).getAttribute('href')).toContain(
        'rule=admins'
      )
    })

    it('revokes the API keys only when the box is ticked', async () => {
      await ask()
      await userEvent.setup().click(screen.getByLabelText(/Also revoke their 4 API keys/))
      await click('Require')
      await vi.waitFor(() => expect(update).toHaveBeenCalledTimes(1))
      expect(update.mock.calls[0][0]).toMatchObject({ revoke_api_keys_without_factor: true })
    })

    it('says so when nobody has to act', async () => {
      impactState = {
        impact: {
          connections: 0,
          api_keys: 0,
          people: { ...people, set_up: 299, by_provider: 0, to_do: 0, cannot: 0 },
        },
        isError: false,
      }
      const { dialog } = await ask()
      expect(dialog).toHaveTextContent('Everybody it covers already has it.')
      expect(dialog).not.toHaveTextContent('Have to set it up')
      expect(screen.queryByRole('checkbox', { name: /API key/ })).toBeNull()
    })

    it('can be saved when the people could not be counted', async () => {
      impactState = { isError: true }
      const { dialog } = await ask()
      expect(dialog).toHaveTextContent('Could not count the people. Saving still works.')
      expect(dialog).toHaveTextContent('AI connections of members without two-factor end now.')
      await click('Try again')
      expect(refetchImpact).toHaveBeenCalledTimes(1)
      await click('Require')
      await vi.waitFor(() => expect(update).toHaveBeenCalledTimes(1))
    })

    it('waits for the numbers before it can be confirmed', async () => {
      impactState = { isError: false }
      await ask()
      expect(screen.getByRole('button', { name: 'Require' })).toBeDisabled()
    })

    it("asks for the owner's own second factor first, in place, and keeps the change", async () => {
      impactState = {
        impact: { connections: 0, api_keys: 0, people: { ...people, you_to_do: true } },
        isError: false,
      }
      const { dialog, view } = await ask()
      expect(dialog).toHaveTextContent('You have no second factor yet. Set yours up first.')
      expect(screen.getByRole('button', { name: 'Require' })).toBeDisabled()
      await click('Set up now')
      expect(screen.getByText('own set-up')).toBeInTheDocument()
      impactState = { impact: { connections: 0, api_keys: 0, people }, isError: false }
      await click('finish set-up')
      expect(refetchImpact).toHaveBeenCalled()
      view.rerender(<SignInSettings />)
      expect(update).not.toHaveBeenCalled()
      await click('Require')
      await vi.waitFor(() => expect(update).toHaveBeenCalledTimes(1))
    })

    it('uses the signed-in step for an account without a password', async () => {
      twoFactorStatus = { supported: true, enabled: false, enroll_through_session: true }
      impactState = {
        impact: { connections: 0, api_keys: 0, people: { ...people, you_to_do: true } },
        isError: false,
      }
      await ask()
      await click('Set up now')
      expect(screen.getByText('session set-up')).toBeInTheDocument()
    })

    it('does not offer a set-up to somebody whose identity provider owns the second factor', async () => {
      twoFactorStatus = { supported: false, enabled: false }
      impactState = {
        impact: { connections: 0, api_keys: 0, people: { ...people, you_to_do: true } },
        isError: false,
      }
      const { dialog } = await ask()
      expect(dialog).toHaveTextContent(/Sign in again through your identity provider/)
      expect(screen.queryByRole('button', { name: 'Set up now' })).toBeNull()
    })

    it("shows the server's refusal in the dialog when the owner has none", async () => {
      impactState = { isError: true }
      update.mockRejectedValueOnce(
        new ApiClientError('refused', 'TWO_FACTOR_SET_UP_YOURS_FIRST', 409)
      )
      const { dialog } = await ask()
      await click('Require')
      await vi.waitFor(() =>
        expect(dialog).toHaveTextContent('You have no second factor yet. Set yours up first.')
      )
      expect(screen.getByRole('button', { name: 'Require' })).toBeDisabled()
    })

    it('shows one dialog with both parts when another change is weaker', async () => {
      settings.security = { ...settings.security, ip_whitelist: ['10.0.0.0/8'] }
      open()
      await userEvent.setup().click(screen.getByLabelText('Require for everyone'))
      fireEvent.change(screen.getByLabelText('IP allowlist'), { target: { value: '' } })
      await click(/^Save/)
      const dialogs = screen.getAllByRole('alertdialog')
      expect(dialogs).toHaveLength(1)
      expect(dialogs[0]).toHaveAccessibleName('Change the sign-in rules?')
      expect(dialogs[0]).toHaveTextContent(
        /Stricter.*214 of 299 people.*Weaker.*allowlist is emptied/
      )
      expect(dialogs[0]).toHaveTextContent('The owner and administrators are told.')
      await click('Save')
      await vi.waitFor(() => expect(update).toHaveBeenCalledTimes(1))
    })
  })
})
