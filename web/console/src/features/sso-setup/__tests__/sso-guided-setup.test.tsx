import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { useState } from 'react'
import { act, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { toast } from 'sonner'
import { emptySamlConfig, type SamlConfig } from '@console/features/saml/types/saml.types'
import type { AdminOrganization } from '@console/features/admin-console/types'

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn(), info: vi.fn() } }))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

// The tab's choice lives in the URL; a state stands in for it here.
vi.mock('@/hooks/use-url-param', () => ({
  useUrlFilter: (_key: string, fallback: string) => useState(fallback),
}))

const state = vi.hoisted(() => ({
  saml: null as SamlConfig | null,
  sp: null as Record<string, unknown> | null | undefined,
  loadSp: vi.fn(),
  providers: [] as Record<string, unknown>[],
  pending: [] as Record<string, unknown>[],
  domains: [] as Record<string, unknown>[],
  save: vi.fn(),
}))

vi.mock('@console/features/sso-lock/api/use-sign-in-lock', () => ({
  useSignInLock: () => ({ data: { locked: false }, mutate: vi.fn() }),
  useTurnOffPreview: () => ({ data: undefined }),
  turnOffConnection: vi.fn(),
  unlockSignIn: vi.fn(),
  lockSignIn: vi.fn(),
}))
vi.mock('@console/features/saml/api/use-saml-config', () => ({
  useSamlConfig: () => ({ data: state.saml, error: undefined, isLoading: false, mutate: vi.fn() }),
  useSpMetadata: () => ({ data: state.sp, isLoading: false, mutate: state.loadSp }),
  useSaveSamlConfig: () => ({ trigger: state.save, isMutating: false }),
  useDeleteSamlConfig: () => ({ trigger: vi.fn(), isMutating: false }),
  usePendingSSOChanges: () => ({ data: { changes: state.pending }, mutate: vi.fn() }),
}))
vi.mock('@console/features/sso/api/use-org-identity-providers', () => ({
  useOrgIdentityProviders: () => ({
    data: state.providers,
    appUrl: 'https://app.example.com',
    mutate: vi.fn(),
  }),
  createOrgIdentityProvider: vi.fn(),
  updateOrgIdentityProvider: vi.fn(),
  deleteOrgIdentityProvider: vi.fn(),
}))
vi.mock('@console/features/verified-domains/api/use-verified-domains', () => ({
  useVerifiedDomains: () => ({
    data: state.domains,
    error: undefined,
    isLoading: false,
    mutate: vi.fn(),
  }),
  useAddVerifiedDomain: () => ({ trigger: vi.fn(), isMutating: false }),
  useVerifyDomain: () => ({ trigger: vi.fn(), isMutating: false }),
  useDeleteVerifiedDomain: () => ({ trigger: vi.fn(), isMutating: false }),
  useUpdateDomainJIT: () => ({ trigger: vi.fn(), isMutating: false }),
  isPendingChange: () => false,
}))
vi.mock('@console/features/admin-console/api/use-admin-organizations', () => ({
  useSSOEnforcement: () => ({
    data: {
      enforced: false,
      readiness: {
        admin_sso_signin: false,
        owner_second_factor: true,
        api_keys: 0,
        connector_grants: 0,
      },
    },
    mutate: vi.fn(),
  }),
  setSSOEnforcement: vi.fn(),
}))
vi.mock('@console/features/admin-console/api/use-platform-roles', () => ({
  usePlatformRoles: () => ({
    data: {
      roles: [
        {
          key: 'platform_owner',
          name: 'Platform owner',
          permissions: ['platform.tenants.sso.write'],
        },
        { key: 'platform_viewer', name: 'Read-only', permissions: ['platform.tenants.read'] },
      ],
    },
  }),
}))
const metadata = vi.hoisted(() => ({
  createSamlAddress: vi.fn(),
  importIdPMetadata: vi.fn(),
  downloadSpMetadata: vi.fn(),
  readMetadataFile: vi.fn(),
  startSamlTest: vi.fn(),
  getSamlTest: vi.fn(),
}))
vi.mock('@console/features/saml/lib/saml-metadata', () => metadata)

import { SSOGuidedSetup } from '../components/sso-guided-setup'

const PEM = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----'
const ENTRA = 'https://sts.windows.net/2f1c0c7e-0000-4000-8000-000000000001/'
const SP = {
  has_address: true,
  entity_id: 'https://app.example.com/api/v1/auth/saml/c1/metadata',
  acs_url: 'https://app.example.com/api/v1/auth/saml/c1/acs',
  login_url: 'https://app.example.com/api/v1/auth/saml/c1/login',
  base_url: 'https://app.example.com',
  legacy: false,
}
const org = (over: Partial<AdminOrganization> = {}) =>
  ({
    id: 'o1',
    name: 'Acme',
    slug: 'acme',
    owner_count: 1,
    saml_enabled: false,
    active_identity_providers: 0,
    sso_enforced: false,
    ...over,
  }) as AdminOrganization

const steps = () => within(screen.getByTestId('sso-setup-steps'))

beforeEach(() => {
  vi.clearAllMocks()
  state.saml = null
  state.sp = { ...SP, has_address: false }
  state.providers = []
  state.pending = []
  state.domains = []
  state.save = vi.fn().mockResolvedValue({})
  metadata.createSamlAddress.mockResolvedValue(SP)
})

describe('SSO guided setup: the provider picker', () => {
  it('a new organization shows the picker, Entra ID recommended, and no steps yet', () => {
    render(<SSOGuidedSetup org={org()} canManage onChanged={vi.fn()} />)
    const picker = screen.getByTestId('sso-method-picker')
    expect(within(picker).getAllByRole('radio')).toHaveLength(5)
    expect(within(picker).getByText('Recommended')).toBeInTheDocument()
    expect(within(picker).getAllByText('SAML, no secret to store')).toHaveLength(3)
    expect(screen.queryByTestId('sso-setup-steps')).not.toBeInTheDocument()
  })

  it.each(['Microsoft Entra ID', 'Okta', 'Google Workspace', 'Other SAML'])(
    '%s over SAML says who cannot use it yet',
    async (name) => {
      render(<SSOGuidedSetup org={org()} canManage onChanged={vi.fn()} />)
      await userEvent.click(screen.getByRole('radio', { name: new RegExp(`^${name}`) }))
      expect(
        screen.getByText(/People who already have a password here cannot use SAML yet/)
      ).toBeVisible()
    }
  )

  it('OIDC does not carry the SAML note', async () => {
    render(<SSOGuidedSetup org={org()} canManage onChanged={vi.fn()} />)
    await userEvent.click(screen.getByRole('radio', { name: /^OIDC/ }))
    expect(screen.queryByText(/cannot use SAML yet/)).toBeNull()
  })

  it('choosing Entra ID opens its six numbered steps', async () => {
    const user = userEvent.setup()
    render(<SSOGuidedSetup org={org()} canManage onChanged={vi.fn()} />)
    await user.click(screen.getByRole('radio', { name: /^Microsoft Entra ID/ }))
    const headings = steps().getAllByRole('heading', { level: 3 })
    expect(headings.map((h) => h.textContent)).toEqual([
      'Add OpenCTEM to Microsoft Entra ID',
      "Paste Entra's metadata URL",
      'Test sign-in',
      'Turn on',
      'Verify the email domain',
      'Require single sign-on',
    ])
  })

  it('a saved Entra configuration opens on Entra ID, marked in use', () => {
    state.saml = {
      ...emptySamlConfig,
      idp_entity_id: ENTRA,
      idp_sso_url: 'https://x',
      idp_certificate: PEM,
      enabled: true,
    }
    state.sp = SP
    render(<SSOGuidedSetup org={org({ saml_enabled: true })} canManage onChanged={vi.fn()} />)
    expect(screen.getByRole('radio', { name: /^Microsoft Entra ID/ })).toBeChecked()
    expect(screen.getByText('In use')).toBeInTheDocument()
    expect(steps().getByText("Paste Entra's metadata URL")).toBeInTheDocument()
  })

  it('an organization with only an OIDC provider opens on OIDC', () => {
    state.providers = [
      {
        id: 'p1',
        provider: 'okta',
        is_active: true,
        display_name: 'Okta',
        client_id: 'c',
        allowed_domains: [],
        auto_provision: true,
        default_role: 'member',
      },
    ]
    render(<SSOGuidedSetup org={org()} canManage onChanged={vi.fn()} />)
    expect(screen.getByRole('radio', { name: /^OIDC/ })).toBeChecked()
    expect(steps().getByText('Register the app at the provider and connect it')).toBeInTheDocument()
  })
})

describe('SSO guided setup: a super admin', () => {
  it('creates the sign-in address when a SAML provider is picked, never on view', async () => {
    metadata.createSamlAddress.mockResolvedValue(SP)
    const user = userEvent.setup()
    render(<SSOGuidedSetup org={org()} canManage onChanged={vi.fn()} />)
    expect(metadata.createSamlAddress).not.toHaveBeenCalled()
    await user.click(screen.getByRole('radio', { name: /^OIDC/ }))
    expect(metadata.createSamlAddress).not.toHaveBeenCalled()
    await user.click(screen.getByRole('radio', { name: /^Microsoft Entra ID/ }))
    await waitFor(() => expect(metadata.createSamlAddress).toHaveBeenCalledWith('o1'))
    expect(metadata.createSamlAddress).toHaveBeenCalledTimes(1)
    expect(steps().queryByRole('heading', { name: 'Create the sign-in address' })).toBeNull()
  })

  it('creates the address for a provider picked before the page knew whether there is one', async () => {
    const user = userEvent.setup()
    state.sp = undefined
    state.loadSp.mockResolvedValueOnce({ ...SP, has_address: false })
    const { unmount } = render(<SSOGuidedSetup org={org()} canManage onChanged={vi.fn()} />)
    await user.click(screen.getByRole('radio', { name: /^Okta/ }))
    await waitFor(() => expect(metadata.createSamlAddress).toHaveBeenCalledExactlyOnceWith('o1'))
    unmount()

    state.loadSp.mockReset().mockResolvedValueOnce(SP)
    render(<SSOGuidedSetup org={org()} canManage onChanged={vi.fn()} />)
    await user.click(screen.getByRole('radio', { name: /^Okta/ }))
    await waitFor(() => expect(state.loadSp).toHaveBeenCalledOnce())
    expect(metadata.createSamlAddress).toHaveBeenCalledTimes(1)
  })

  it('does not create the address again when it exists, nor for a read-only administrator', async () => {
    const user = userEvent.setup()
    state.sp = SP
    const { unmount } = render(<SSOGuidedSetup org={org()} canManage onChanged={vi.fn()} />)
    await user.click(screen.getByRole('radio', { name: /^Okta/ }))
    unmount()
    state.sp = { ...SP, has_address: false }
    render(<SSOGuidedSetup org={org()} canManage={false} onChanged={vi.fn()} />)
    await user.click(screen.getByRole('radio', { name: /^Okta/ }))
    expect(metadata.createSamlAddress).not.toHaveBeenCalled()
  })

  it('shows the two values with copy buttons and the Entra claim once the address exists', async () => {
    state.sp = SP
    const user = userEvent.setup()
    render(<SSOGuidedSetup org={org()} canManage onChanged={vi.fn()} />)
    await user.click(screen.getByRole('radio', { name: /^Microsoft Entra ID/ }))
    expect(steps().getByRole('button', { name: 'Download the metadata file' })).toBeInTheDocument()
    expect(steps().getByRole('button', { name: 'Copy Reply URL' })).toBeInTheDocument()
    expect(steps().getByText(/user\.objectid/)).toBeInTheDocument()
    expect(steps().getByText('Entity ID')).toBeInTheDocument()
    expect(steps().getByText('ACS URL')).toBeInTheDocument()
  })

  it('pasting the metadata URL fills the values and shows the certificate expiry', async () => {
    state.sp = SP
    metadata.importIdPMetadata.mockResolvedValue({
      idp_entity_id: ENTRA,
      idp_sso_url: 'https://login.microsoftonline.com/x/saml2',
      idp_sso_binding: 'redirect',
      idp_certificate: PEM,
      certificates: [
        { pem: PEM, subject: 'CN=x', not_after: '2099-01-02T00:00:00Z', sha256: 'aa' },
      ],
    })
    const user = userEvent.setup()
    render(<SSOGuidedSetup org={org()} canManage onChanged={vi.fn()} />)
    await user.click(screen.getByRole('radio', { name: /^Microsoft Entra ID/ }))
    await user.type(
      steps().getByLabelText('Metadata URL'),
      'https://login.microsoftonline.com/m.xml'
    )
    await user.click(steps().getByRole('button', { name: 'Import' }))
    expect(metadata.importIdPMetadata).toHaveBeenCalledWith('o1', {
      metadata_url: 'https://login.microsoftonline.com/m.xml',
    })
    await waitFor(() =>
      expect(
        steps().getByText('Found login.microsoftonline.com, certificate valid to 2099-01-02')
      ).toBeInTheDocument()
    )
    // The draft is testable at once; nothing was saved.
    expect(state.save).not.toHaveBeenCalled()
    expect(steps().getByRole('button', { name: 'Test sign-in' })).toBeEnabled()
  })

  it('keeps the manual fields folded under Enter details by hand', async () => {
    const user = userEvent.setup()
    render(<SSOGuidedSetup org={org()} canManage onChanged={vi.fn()} />)
    await user.click(screen.getByRole('radio', { name: /^Other SAML/ }))
    expect(screen.queryByLabelText('IdP entity ID (issuer)')).not.toBeInTheDocument()
    await user.click(steps().getByRole('button', { name: 'Enter details by hand' }))
    expect(screen.getByLabelText('IdP entity ID (issuer)')).toBeInTheDocument()
  })

  it('Google takes a metadata file, not a URL', async () => {
    state.sp = SP
    const user = userEvent.setup()
    render(<SSOGuidedSetup org={org()} canManage onChanged={vi.fn()} />)
    await user.click(screen.getByRole('radio', { name: /^Google Workspace/ }))
    expect(steps().queryByLabelText('Metadata URL')).not.toBeInTheDocument()
    expect(steps().getByRole('button', { name: 'Upload file' })).toBeInTheDocument()
  })

  it('shows a change waiting for an owner on the Turn on step', async () => {
    state.pending = [
      {
        id: 'c1',
        kind: 'saml_config',
        status: 'pending',
        summary: 'SAML',
        expires_at: '2099-01-01T00:00:00Z',
      },
    ]
    const user = userEvent.setup()
    render(<SSOGuidedSetup org={org()} canManage onChanged={vi.fn()} />)
    await user.click(screen.getByRole('radio', { name: /^Microsoft Entra ID/ }))
    const step4 = steps().getByRole('heading', { name: 'Turn on' })
    expect(step4.closest('li')).toHaveAttribute('data-state', 'waiting')
    expect(
      within(step4.closest('li') as HTMLElement).getByText("Waiting for an owner's approval")
    ).toBeInTheDocument()
  })

  it('shows the TXT record to publish with a copy button', async () => {
    state.domains = [
      {
        id: 'd1',
        domain: 'corp.example',
        status: 'pending',
        created_at: '2026-10-01T00:00:00Z',
        instructions: {
          host: '_openctem-verify.corp.example',
          type: 'TXT',
          value: 'openctem-domain-verification=tok',
        },
      },
    ]
    const user = userEvent.setup()
    render(<SSOGuidedSetup org={org()} canManage onChanged={vi.fn()} />)
    await user.click(screen.getByRole('radio', { name: /^Microsoft Entra ID/ }))
    expect(steps().getByText('openctem-domain-verification=tok')).toBeInTheDocument()
    expect(steps().getByRole('button', { name: 'Copy Value' })).toBeInTheDocument()
  })

  it('keeps the sign-in page link for OIDC and the Sign-on URL under Details for SAML', async () => {
    state.sp = SP
    const user = userEvent.setup()
    render(<SSOGuidedSetup org={org()} canManage onChanged={vi.fn()} />)
    await user.click(screen.getByRole('radio', { name: /^Okta/ }))
    expect(steps().queryByRole('link', { name: /Open the SAML sign-in/ })).toBeNull()
    expect(steps().queryByText(SP.login_url)).toBeNull()
    await user.click(steps().getAllByRole('button', { name: 'Details' })[0])
    expect(steps().getByText(SP.login_url)).toBeInTheDocument()
    await user.click(screen.getByRole('radio', { name: /^OIDC/ }))
    expect(steps().getByRole('link', { name: /Open the sign-in page/ })).toHaveAttribute(
      'href',
      'https://app.example.com/login?org=acme'
    )
  })
})

describe('SSO guided setup: test sign-in before turning on', () => {
  const OKTA = 'http://www.okta.com/exk1abcd'
  const complete = (over: Partial<SamlConfig> = {}): SamlConfig => ({
    ...emptySamlConfig,
    idp_entity_id: OKTA,
    idp_sso_url: 'https://acme.okta.com/app/x/sso/saml',
    idp_certificate: PEM,
    enabled: false,
    ...over,
  })
  const popup = {
    closed: false,
    close: vi.fn(),
    opener: null as unknown,
    location: { pathname: '/saml-test-window' },
    document: document.implementation.createHTMLDocument(''),
  }
  const started = {
    test_id: 't1',
    url: 'https://app.example.com/api/v1/auth/saml/c1/test',
    token: 'one-time-token',
    expires_at: '2099-01-01T00:00:00Z',
  }
  const submitted: { action: string; token: string }[] = []
  let open: ReturnType<typeof vi.fn>

  beforeEach(() => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    popup.close = vi.fn()
    popup.opener = window
    popup.document = document.implementation.createHTMLDocument('')
    popup.document.body.innerHTML =
      '<form method="post" data-app-origin="https://app.example.com"><input type="hidden" name="token"></form>'
    Object.defineProperty(popup.document, 'readyState', { value: 'complete' })
    submitted.length = 0
    vi.spyOn(HTMLFormElement.prototype, 'submit').mockImplementation(function (
      this: HTMLFormElement
    ) {
      submitted.push({
        action: this.getAttribute('action') ?? '',
        token: (this.elements.namedItem('token') as HTMLInputElement).value,
      })
    })
    open = vi.fn().mockReturnValue(popup)
    vi.stubGlobal('open', open)
    state.saml = complete()
    state.sp = SP
    metadata.startSamlTest.mockResolvedValue(started)
  })
  afterEach(() => {
    vi.useRealTimers()
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
  })

  const setup = async () => {
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime })
    render(<SSOGuidedSetup org={org()} canManage onChanged={vi.fn()} />)
    await user.click(screen.getByRole('radio', { name: /^Okta/ }))
    return user
  }
  const stepOf = (name: string) =>
    within(steps().getByRole('heading', { name }).closest('li') as HTMLElement)
  const poll = () => act(() => vi.advanceTimersByTimeAsync(2000))

  it('runs the test with the draft values, waits, and shows who signed in', async () => {
    metadata.getSamlTest
      .mockResolvedValueOnce({ test_id: 't1', status: 'pending' })
      .mockResolvedValueOnce({
        test_id: 't1',
        status: 'passed',
        email: 'ada@corp.example',
        domain: 'corp.example',
        domain_verified: true,
        stable_subject: 'persistent_name_id',
      })
    const user = await setup()
    await user.click(stepOf('Test sign-in').getByRole('button', { name: 'Test sign-in' }))
    expect(open).toHaveBeenCalledTimes(1)
    await waitFor(() => expect(metadata.startSamlTest).toHaveBeenCalled())
    expect(metadata.startSamlTest).toHaveBeenCalledWith('o1', {
      idp_entity_id: OKTA,
      idp_sso_url: 'https://acme.okta.com/app/x/sso/saml',
      idp_certificate: PEM,
    })
    await waitFor(() => expect(submitted).toHaveLength(1))
    // The token goes in a POST body sent by the popup itself, never in an
    // address, and the popup cannot reach back to the console.
    expect(submitted[0]).toEqual({
      action: started.url,
      token: 'one-time-token',
    })
    expect(popup.opener).toBeNull()
    expect(started.url).not.toContain('?')
    expect(stepOf('Test sign-in').getByText('Waiting for Okta…')).toBeInTheDocument()
    await poll()
    expect(stepOf('Test sign-in').getByText('Waiting for Okta…')).toBeInTheDocument()
    await poll()
    expect(stepOf('Test sign-in').getByText('Signed in as ada@corp.example')).toBeInTheDocument()
    expect(
      stepOf('Test sign-in').getByText('The domain corp.example is verified.')
    ).toBeInTheDocument()
    expect(popup.close).toHaveBeenCalled()
  })

  it('names the setting to fix when the provider sent no permanent user ID', async () => {
    metadata.getSamlTest.mockResolvedValue({
      test_id: 't1',
      status: 'failed',
      reason: 'no_stable_id',
    })
    const user = await setup()
    await user.click(stepOf('Test sign-in').getByRole('button', { name: 'Test sign-in' }))
    await waitFor(() => expect(submitted).toHaveLength(1))
    await poll()
    expect(
      stepOf('Test sign-in').getByText(
        'Okta sent no permanent user ID. Set the name identifier format to Persistent and test again.'
      )
    ).toBeInTheDocument()
    expect(stepOf('Turn on').getByRole('button', { name: 'Turn on' })).toBeDisabled()
  })

  it('Cancel stops the wait and closes the popup', async () => {
    metadata.getSamlTest.mockResolvedValue({ test_id: 't1', status: 'pending' })
    const user = await setup()
    await user.click(stepOf('Test sign-in').getByRole('button', { name: 'Test sign-in' }))
    await waitFor(() => expect(submitted).toHaveLength(1))
    await user.click(stepOf('Test sign-in').getByRole('button', { name: 'Cancel' }))
    expect(popup.close).toHaveBeenCalled()
    expect(stepOf('Test sign-in').getByRole('button', { name: 'Test sign-in' })).toBeInTheDocument()
  })

  it('offers Turn on only after a pass on the same values; before, test first and More', async () => {
    metadata.getSamlTest.mockResolvedValue({
      test_id: 't1',
      status: 'passed',
      email: 'ada@corp.example',
      domain: 'corp.example',
      domain_verified: false,
    })
    const user = await setup()
    // Untested: the primary action is the test, Turn on is not offered.
    expect(stepOf('Turn on').getByRole('button', { name: 'Turn on' })).toBeDisabled()
    expect(stepOf('Turn on').getByText('Test sign-in first.')).toBeInTheDocument()
    expect(steps().getAllByRole('button', { name: 'Test sign-in' })).toHaveLength(1)
    await user.click(stepOf('Turn on').getByRole('button', { name: 'More' }))
    expect(await screen.findByRole('menuitem', { name: 'Turn on without testing' })).toBeVisible()
    await user.keyboard('{Escape}')

    await user.click(stepOf('Test sign-in').getByRole('button', { name: 'Test sign-in' }))
    await waitFor(() => expect(submitted).toHaveLength(1))
    await poll()
    await waitFor(() =>
      expect(stepOf('Turn on').getByRole('button', { name: 'Turn on' })).toBeEnabled()
    )
    await user.click(stepOf('Turn on').getByRole('button', { name: 'Turn on' }))
    await waitFor(() => expect(state.save).toHaveBeenCalled())
    expect(state.save.mock.calls[0][0]).toMatchObject({ enabled: true, idp_entity_id: OKTA })
  })

  it('changing a value after a pass drops back to test first', async () => {
    metadata.getSamlTest.mockResolvedValue({
      test_id: 't1',
      status: 'passed',
      email: 'ada@corp.example',
      domain: 'corp.example',
      domain_verified: true,
    })
    const user = await setup()
    await user.click(stepOf('Test sign-in').getByRole('button', { name: 'Test sign-in' }))
    await waitFor(() => expect(submitted).toHaveLength(1))
    await poll()
    await waitFor(() =>
      expect(stepOf('Turn on').getByRole('button', { name: 'Turn on' })).toBeEnabled()
    )
    await user.click(
      stepOf("Paste Okta's metadata URL").getByRole('button', { name: 'Enter details by hand' })
    )
    await user.type(screen.getByLabelText('IdP entity ID (issuer)'), 'x')
    expect(stepOf('Turn on').getByRole('button', { name: 'Turn on' })).toBeDisabled()
    expect(stepOf('Test sign-in').getByText(/values changed since this test/)).toBeInTheDocument()
    expect(stepOf('Turn on').getByRole('button', { name: 'More' })).toBeInTheDocument()
  })

  it('Turn on without testing saves with sign-in on (power kept)', async () => {
    const user = await setup()
    await user.click(stepOf('Turn on').getByRole('button', { name: 'More' }))
    await user.click(await screen.findByRole('menuitem', { name: 'Turn on without testing' }))
    await waitFor(() => expect(state.save).toHaveBeenCalled())
    expect(state.save.mock.calls[0][0]).toMatchObject({ enabled: true })
    expect(metadata.startSamlTest).not.toHaveBeenCalled()
  })

  it('saving another value leaves whether it is on to the server', async () => {
    state.saml = { ...complete(), enabled: true }
    const user = await setup()
    await user.click(
      stepOf("Paste Okta's metadata URL").getByRole('button', { name: 'Enter details by hand' })
    )
    await user.type(screen.getByLabelText('IdP entity ID (issuer)'), 'x')
    await user.click(stepOf('Turn on').getByRole('button', { name: 'Save changes' }))
    await waitFor(() => expect(state.save).toHaveBeenCalled())
    expect(state.save.mock.calls[0][0]).toMatchObject({ enabled_unchanged: true })
    state.save.mockClear()
    await user.click(stepOf('Turn on').getByRole('button', { name: 'Turn off' }))
    await waitFor(() => expect(state.save).toHaveBeenCalled())
    expect(state.save.mock.calls[0][0]).toMatchObject({ enabled: false, enabled_unchanged: false })
  })

  it('an http sign-in address: says why, posts nowhere, Turn on without testing stays', async () => {
    state.saml = { ...complete(), idp_sso_url: 'http://idp.corp.example/sso' }
    const user = await setup()
    await user.click(stepOf('Test sign-in').getByRole('button', { name: 'Test sign-in' }))
    await waitFor(() =>
      expect(toast.error).toHaveBeenCalledWith(
        expect.stringMatching(/sign-in address uses http.*Turn on without testing/)
      )
    )
    expect(submitted).toHaveLength(0)
    expect(popup.close).toHaveBeenCalled()
    await user.click(stepOf('Turn on').getByRole('button', { name: 'More' }))
    expect(
      await screen.findByRole('menuitem', { name: 'Turn on without testing' })
    ).not.toHaveAttribute('aria-disabled', 'true')
  })

  it('keeps who can join folded: Viewer by default, domains under Details', async () => {
    state.saml = null
    const user = await setup()
    expect(screen.queryByLabelText('Default role for new users')).not.toBeInTheDocument()
    await user.click(stepOf('Turn on').getByRole('button', { name: 'Who can join' }))
    expect(screen.getByLabelText('Default role for new users')).toHaveTextContent('Viewer')
    expect(
      screen.getByRole('switch', { name: 'Let people from verified domains join' })
    ).toBeChecked()
    expect(screen.queryByLabelText('Allowed email domains')).not.toBeInTheDocument()
  })

  it('the test needs the provider values first', async () => {
    state.saml = null
    await setup()
    expect(stepOf('Test sign-in').getByRole('button', { name: 'Test sign-in' })).toBeDisabled()
    expect(stepOf('Test sign-in').getByText('Import the metadata first.')).toBeInTheDocument()
  })
})

describe('SSO guided setup: a read-only administrator', () => {
  it('sees the same steps, values as text, and who can act instead of the actions', async () => {
    state.saml = {
      ...emptySamlConfig,
      idp_entity_id: ENTRA,
      idp_sso_url: 'https://login.microsoftonline.com/x/saml2',
      idp_certificate: PEM,
      enabled: false,
    }
    state.sp = SP
    render(
      <SSOGuidedSetup org={org({ saml_enabled: true })} canManage={false} onChanged={vi.fn()} />
    )
    expect(
      screen.getByText(
        "You can view this organization's single sign-on setup. Each step says who can change it."
      )
    ).toBeInTheDocument()
    expect(steps().getAllByRole('heading', { level: 3 })).toHaveLength(6)
    // Values, never editable-looking empty fields.
    expect(steps().getByText(ENTRA)).toBeInTheDocument()
    expect(steps().queryAllByRole('textbox')).toHaveLength(0)
    expect(steps().queryByRole('switch')).not.toBeInTheDocument()
    expect(steps().queryByRole('button', { name: 'Save changes' })).not.toBeInTheDocument()
    expect(steps().queryByRole('button', { name: 'Test sign-in' })).not.toBeInTheDocument()
    expect(steps().queryByRole('button', { name: 'Turn on' })).not.toBeInTheDocument()
    expect(steps().queryByRole('button', { name: 'More' })).not.toBeInTheDocument()
    expect(steps().queryByRole('button', { name: 'Import' })).not.toBeInTheDocument()
    expect(steps().queryByRole('button', { name: 'Enter details by hand' })).not.toBeInTheDocument()
    // Each action names the role that can do it.
    const hints = steps().getAllByTestId('step-needs-role')
    expect(hints.length).toBeGreaterThanOrEqual(4)
    expect(hints[0]).toHaveTextContent('Needs a Platform owner.')
  })

  it('a new organization reads Not set and offers no create button', async () => {
    const user = userEvent.setup()
    render(<SSOGuidedSetup org={org()} canManage={false} onChanged={vi.fn()} />)
    await user.click(screen.getByRole('radio', { name: /^Microsoft Entra ID/ }))
    expect(
      steps().queryByRole('button', { name: 'Create the sign-in address' })
    ).not.toBeInTheDocument()
    expect(steps().getAllByText('Not set').length).toBeGreaterThanOrEqual(3)
    expect(steps().getAllByTestId('step-needs-role')[0]).toHaveTextContent(
      'Needs a Platform owner.'
    )
  })

  it('OIDC providers show saved values and never the secret', async () => {
    state.providers = [
      {
        id: 'p1',
        provider: 'entra_id',
        is_active: true,
        display_name: 'Corp',
        client_id: 'cid-1',
        tenant_identifier: '2f1c0c7e-0000-4000-8000-000000000001',
        allowed_domains: ['corp.example'],
        auto_provision: true,
        default_role: 'member',
      },
    ]
    const user = userEvent.setup()
    render(
      <SSOGuidedSetup
        org={org({ active_identity_providers: 1 })}
        canManage={false}
        onChanged={vi.fn()}
      />
    )
    await user.click(steps().getByRole('button', { name: /^Microsoft Entra ID/ }))
    expect(steps().getByText('cid-1')).toBeInTheDocument()
    expect(steps().getByText('Stored, not shown')).toBeInTheDocument()
    expect(steps().queryAllByRole('textbox')).toHaveLength(0)
    expect(steps().getByText('xms_edov')).toBeInTheDocument()
    expect(
      steps().getByRole('button', { name: /Copy ID token claim \(required\)/ })
    ).toBeInTheDocument()
  })
})
