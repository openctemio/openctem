import { beforeEach, describe, expect, it, vi } from 'vitest'
import { useState } from 'react'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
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
  sp: null as Record<string, unknown> | null,
  providers: [] as Record<string, unknown>[],
  pending: [] as Record<string, unknown>[],
  domains: [] as Record<string, unknown>[],
}))

vi.mock('@console/features/saml/api/use-saml-config', () => ({
  useSamlConfig: () => ({ data: state.saml, error: undefined, isLoading: false, mutate: vi.fn() }),
  useSpMetadata: () => ({ data: state.sp, isLoading: false, mutate: vi.fn() }),
  useSaveSamlConfig: () => ({ trigger: vi.fn(), isMutating: false }),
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

  it('choosing Entra ID opens its seven numbered steps', async () => {
    const user = userEvent.setup()
    render(<SSOGuidedSetup org={org()} canManage onChanged={vi.fn()} />)
    await user.click(screen.getByRole('radio', { name: /^Microsoft Entra ID/ }))
    const headings = steps().getAllByRole('heading', { level: 3 })
    expect(headings.map((h) => h.textContent)).toEqual([
      'Create the sign-in address',
      'Download the metadata file and upload it in Entra',
      "Paste Entra's federation metadata URL",
      'Turn on sign-in and save',
      'Verify the email domain',
      'Test sign-in',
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
    expect(steps().getByText("Paste Entra's federation metadata URL")).toBeInTheDocument()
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
  it('creates the sign-in address with one click', async () => {
    metadata.createSamlAddress.mockResolvedValue(SP)
    const user = userEvent.setup()
    render(<SSOGuidedSetup org={org()} canManage onChanged={vi.fn()} />)
    await user.click(screen.getByRole('radio', { name: /^Microsoft Entra ID/ }))
    await user.click(steps().getByRole('button', { name: 'Create the sign-in address' }))
    expect(metadata.createSamlAddress).toHaveBeenCalledWith('o1')
  })

  it('shows the addresses with copy buttons and the Entra claim once the address exists', async () => {
    state.sp = SP
    const user = userEvent.setup()
    render(<SSOGuidedSetup org={org()} canManage onChanged={vi.fn()} />)
    await user.click(screen.getByRole('radio', { name: /^Microsoft Entra ID/ }))
    expect(steps().getByRole('button', { name: 'Download the metadata file' })).toBeInTheDocument()
    expect(steps().getByRole('button', { name: 'Copy ACS (reply) URL' })).toBeInTheDocument()
    expect(steps().getByText('user.objectid')).toBeInTheDocument()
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
    await waitFor(() => expect(steps().getByText(ENTRA)).toBeInTheDocument())
    expect(steps().getByText(/1 in total, the first expires on 2099-01-02/)).toBeInTheDocument()
    expect(steps().getByText('Not saved yet: save in the next step.')).toBeInTheDocument()
    expect(steps().getByRole('button', { name: 'Save changes' })).toBeEnabled()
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

  it('shows a change waiting for an owner on step 4', async () => {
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
    const step4 = steps().getByRole('heading', { name: 'Turn on sign-in and save' })
    expect(step4.closest('li')).toHaveAttribute('data-state', 'waiting')
    expect(
      within(step4.closest('li') as HTMLElement).getByText("Waiting for an owner's approval")
    ).toBeInTheDocument()
  })

  it('shows the TXT record to publish with a copy button, and the test link', async () => {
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
    // SAML starts at the connection's own address (the sign-in page lists OIDC only).
    expect(steps().getByText(/Give this address .* to the members/)).toBeInTheDocument()
  })

  it('the test step links the SAML sign-in address for SAML and the sign-in page for OIDC', async () => {
    state.sp = SP
    const user = userEvent.setup()
    render(<SSOGuidedSetup org={org()} canManage onChanged={vi.fn()} />)
    await user.click(screen.getByRole('radio', { name: /^Okta/ }))
    expect(steps().getByRole('link', { name: /Open the SAML sign-in/ })).toHaveAttribute(
      'href',
      SP.login_url
    )
    await user.click(screen.getByRole('radio', { name: /^OIDC/ }))
    expect(steps().getByRole('link', { name: /Open the sign-in page/ })).toHaveAttribute(
      'href',
      'https://app.example.com/login?org=acme'
    )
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
    expect(steps().getAllByRole('heading', { level: 3 })).toHaveLength(7)
    // Values, never editable-looking empty fields.
    expect(steps().getByText(ENTRA)).toBeInTheDocument()
    expect(steps().queryAllByRole('textbox')).toHaveLength(0)
    expect(steps().queryByRole('switch')).not.toBeInTheDocument()
    expect(steps().queryByRole('button', { name: 'Save changes' })).not.toBeInTheDocument()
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
