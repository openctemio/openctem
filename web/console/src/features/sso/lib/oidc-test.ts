'use client'

/**
 * The test sign-in of an OpenID Connect provider with the values in the form
 * (API design: server/docs/architecture/sso-authentication.md, "Test
 * sign-in"). Nothing is saved and nobody is signed in.
 */

import { adminFetch } from '@console/lib/admin-api/client'
import { useSignInTest } from '@console/features/saml/lib/use-saml-test'
import type { IdentityProvider, SSOProviderType } from '@/features/sso/types/sso.types'
import { isEntraDirectoryId } from './entra-directory'

export interface OidcTestDraft {
  provider: SSOProviderType
  client_id: string
  /** Empty: the stored secret, for the stored directory or address only. */
  client_secret: string
  tenant_identifier: string
  allowed_domains: string[]
}

export interface OidcTestResult {
  test_id: string
  status: 'pending' | 'passed' | 'failed'
  reason?:
    | 'provider_refused'
    | 'client_refused'
    | 'exchange_failed'
    | 'invalid_token'
    | 'email_unverified'
    | 'no_email'
    | 'profile_failed'
    | 'domain_not_allowed'
    | 'other_browser'
    | 'internal'
    | 'timeout'
  detail?: string
  email?: string
  name?: string
  domain?: string
  domain_verified?: boolean
  checked_at?: string
}

const OIDC_TEST_PATH = /^\/api\/v1\/auth\/sso-test\/[a-z_]+$/

const base = (tenantId: string) => `/tenants/${tenantId}/sso/identity-provider-tests`

function oidcDraftKey(d: OidcTestDraft): string {
  return JSON.stringify([
    d.provider,
    d.client_id.trim(),
    d.client_secret,
    d.tenant_identifier.trim(),
    d.allowed_domains,
  ])
}

export function useOidcSignInTest(tenantId: string) {
  const test = useSignInTest<OidcTestDraft, OidcTestResult>({
    start: (draft) => adminFetch(base(tenantId), { method: 'POST', body: draft }),
    read: (testId) => adminFetch(`${base(tenantId)}/${encodeURIComponent(testId)}`),
    keyOf: oidcDraftKey,
    // Every OpenID Connect address is https: the API builds it.
    idpUrl: () => '',
    path: OIDC_TEST_PATH,
    failed: (test_id, reason) => ({ test_id, status: 'failed', reason }),
  })
  return { ...test, keyOf: oidcDraftKey }
}

/** What is missing before the values can be tested. */
export type OidcTestGap = 'values' | 'secret' | null

export function oidcTestGap(
  draft: OidcTestDraft,
  saved: Pick<IdentityProvider, 'tenant_identifier'> | undefined
): OidcTestGap {
  const address = draft.tenant_identifier.trim()
  if (!draft.client_id.trim()) return 'values'
  if (draft.provider === 'entra_id' && !isEntraDirectoryId(address)) return 'values'
  if (draft.provider === 'okta' && !address) return 'values'
  if (draft.client_secret) return null
  if (!saved) return 'values'
  // The stored secret is only ever sent where it was stored for.
  return (saved.tenant_identifier ?? '').trim().toLowerCase() === address.toLowerCase()
    ? null
    : 'secret'
}
