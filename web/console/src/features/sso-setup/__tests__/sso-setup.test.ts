import { describe, expect, it } from 'vitest'
import { emptySamlConfig, type SamlConfig } from '@console/features/saml/types/saml.types'
import type { IdentityProvider } from '@/features/sso/types/sso.types'
import type { SSOChange } from '@/features/sso-approvals/api/use-sso-changes'
import {
  certificateCount,
  domainStepState,
  methodInUse,
  oidcStepState,
  parseMethod,
  pendingKinds,
  samlStepStates,
  samlVendorOf,
  testSignInUrl,
} from '../lib/sso-setup'

const PEM = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----'
const saml = (over: Partial<SamlConfig> = {}): SamlConfig => ({
  ...emptySamlConfig,
  idp_entity_id: 'https://sts.windows.net/2f1c0c7e-0000-4000-8000-000000000001/',
  idp_sso_url: 'https://login.microsoftonline.com/x/saml2',
  idp_certificate: PEM,
  ...over,
})
const provider = (over: Partial<IdentityProvider> = {}) =>
  ({ id: 'p1', provider: 'okta', is_active: true, ...over }) as IdentityProvider

describe('samlVendorOf', () => {
  it('names the provider behind the issuer formats they publish', () => {
    expect(samlVendorOf('https://sts.windows.net/2f1c0c7e-0000-4000-8000-000000000001/')).toBe(
      'entra'
    )
    expect(samlVendorOf('http://www.okta.com/exk1abcd')).toBe('okta')
    expect(samlVendorOf('https://acme.okta.com/app/x/sso/saml/metadata')).toBe('okta')
    expect(samlVendorOf('https://accounts.google.com/o/saml2?idpid=C01')).toBe('google')
  })

  it('treats anything else, and look-alike hosts, as other SAML', () => {
    expect(samlVendorOf('https://idp.example.com/saml')).toBe('saml')
    expect(samlVendorOf('https://sts.windows.net.evil.example/x')).toBe('saml')
    expect(samlVendorOf('https://okta.com.evil.example/x')).toBe('saml')
    expect(samlVendorOf('https://accounts.google.com/other')).toBe('saml')
    expect(samlVendorOf('urn:example:idp')).toBe('saml')
    expect(samlVendorOf('')).toBe('saml')
    expect(samlVendorOf(undefined)).toBe('saml')
  })
})

describe('methodInUse', () => {
  it('opens a saved SAML configuration on its provider', () => {
    expect(methodInUse(saml(), [])).toBe('entra')
    expect(methodInUse(saml({ idp_entity_id: 'http://www.okta.com/exk1' }), [])).toBe('okta')
  })
  it('prefers SAML over OIDC, then OIDC, then nothing', () => {
    expect(methodInUse(saml(), [provider()])).toBe('entra')
    expect(methodInUse(null, [provider()])).toBe('oidc')
    expect(methodInUse(null, [])).toBe('')
    expect(methodInUse(saml({ idp_entity_id: '  ' }), undefined)).toBe('')
  })
})

describe('parseMethod', () => {
  it('accepts only the known methods', () => {
    expect(parseMethod('entra')).toBe('entra')
    expect(parseMethod('oidc')).toBe('oidc')
    expect(parseMethod('javascript:alert(1)')).toBe('')
    expect(parseMethod(null)).toBe('')
  })
})

describe('samlStepStates', () => {
  const input = (over: Partial<Parameters<typeof samlStepStates>[0]>) => ({
    hasAddress: true,
    saved: null,
    draft: emptySamlConfig,
    pending: false,
    tested: false,
    ...over,
  })

  it('a new organization has every step to do', () => {
    expect(samlStepStates(input({ hasAddress: false }))).toEqual({
      register: 'todo',
      idp: 'todo',
      test: 'todo',
      enable: 'todo',
    })
  })

  it('an import completes the metadata step before it is saved, not the others', () => {
    expect(samlStepStates(input({ draft: saml() }))).toEqual({
      register: 'todo',
      idp: 'done',
      test: 'todo',
      enable: 'todo',
    })
  })

  it('a pass completes the test step, but not turning on', () => {
    expect(samlStepStates(input({ draft: saml(), tested: true }))).toMatchObject({
      test: 'done',
      enable: 'todo',
    })
  })

  it('a saved, enabled configuration completes every step', () => {
    const s = saml({ enabled: true })
    expect(samlStepStates(input({ saved: s, draft: s }))).toEqual({
      register: 'done',
      idp: 'done',
      test: 'done',
      enable: 'done',
    })
  })

  it('a saved but disabled configuration leaves turning on to do', () => {
    const s = saml({ enabled: false })
    expect(samlStepStates(input({ saved: s, draft: s })).enable).toBe('todo')
  })

  it('a change waiting for an owner shows on the Turn on step', () => {
    expect(samlStepStates(input({ draft: saml(), pending: true })).enable).toBe('waiting')
  })
})

describe('pendingKinds', () => {
  const change = (kind: SSOChange['kind'], status: SSOChange['status'] = 'pending') =>
    ({ id: kind, kind, status }) as SSOChange
  it('sorts pending changes by the step they belong to', () => {
    expect(pendingKinds([change('saml_config')])).toEqual({
      saml: true,
      oidc: false,
      domain: false,
    })
    expect(pendingKinds([change('idp_update'), change('domain_jit')])).toEqual({
      saml: false,
      oidc: true,
      domain: true,
    })
  })
  it('ignores decided changes', () => {
    expect(pendingKinds([change('saml_config', 'approved')]).saml).toBe(false)
    expect(pendingKinds(undefined).saml).toBe(false)
  })
})

describe('other steps', () => {
  it('OIDC is done once an active provider exists', () => {
    expect(oidcStepState([provider({ is_active: false })], false)).toBe('todo')
    expect(oidcStepState([provider()], false)).toBe('done')
    expect(oidcStepState([], true)).toBe('waiting')
  })
  it('the domain step is done with one verified domain', () => {
    expect(domainStepState([{ status: 'pending' }], false)).toBe('todo')
    expect(domainStepState([{ status: 'pending' }, { status: 'verified' }], false)).toBe('done')
    expect(domainStepState([], true)).toBe('waiting')
  })
  it('counts the certificates of a stored field', () => {
    expect(certificateCount(`${PEM}\n${PEM}`)).toBe(2)
    expect(certificateCount('')).toBe(0)
  })
})

describe('testSignInUrl', () => {
  it('builds the sign-in page of the organization on the app address', () => {
    expect(testSignInUrl('https://app.example.com/', 'acme')).toBe(
      'https://app.example.com/login?org=acme'
    )
    expect(testSignInUrl('https://app.example.com', 'a b&c')).toBe(
      'https://app.example.com/login?org=a%20b%26c'
    )
  })
  it('gives nothing without an http(s) address or a slug', () => {
    expect(testSignInUrl('', 'acme')).toBeNull()
    expect(testSignInUrl('javascript:alert(1)', 'acme')).toBeNull()
    expect(testSignInUrl('https://app.example.com', '')).toBeNull()
  })
})
