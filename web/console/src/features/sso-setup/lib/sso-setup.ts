/**
 * The guided single sign-on setup of an organization (admin console,
 * Organizations > Single sign-on): which identity provider, and the state of
 * each setup step, computed from what the API holds. Nothing here is a guess:
 * a step is done only when the record shows it (design:
 * server/docs/how-to/configure-entraid.md).
 */

import type { SamlConfig } from '@console/features/saml/types/saml.types'
import type { GuidedStepState } from '@/features/shared/components/guided-step'
import type { SSOChange } from '@/features/sso-approvals/api/use-sso-changes'
import type { IdentityProvider } from '@/features/sso/types/sso.types'

/**
 * How the organization signs in. The first four are SAML (the platform holds
 * only the identity provider's public signing certificates, no secret); OIDC
 * needs a client secret.
 */
export type SSOMethod = 'entra' | 'okta' | 'google' | 'saml' | 'oidc'
export type SamlVendor = Exclude<SSOMethod, 'oidc'>

/** In the picker's order: the recommended one first. */
export const SSO_METHODS: readonly SSOMethod[] = ['entra', 'okta', 'google', 'saml', 'oidc']

export function isSamlMethod(m: SSOMethod | ''): m is SamlVendor {
  return m !== '' && m !== 'oidc'
}

/** A method from the URL; anything else is no choice. */
export function parseMethod(raw: string | null | undefined): SSOMethod | '' {
  return (SSO_METHODS as readonly string[]).includes(raw ?? '') ? (raw as SSOMethod) : ''
}

/**
 * The identity provider behind a SAML issuer (entity ID), from the issuer
 * formats the providers publish. Only picks which instructions to show: it
 * grants nothing, and an unknown issuer is "other SAML".
 */
export function samlVendorOf(entityId: string | null | undefined): SamlVendor {
  let u: URL
  try {
    u = new URL((entityId ?? '').trim())
  } catch {
    return 'saml'
  }
  const host = u.hostname.toLowerCase()
  if (host === 'sts.windows.net' || host === 'login.microsoftonline.com') return 'entra'
  if (host === 'www.okta.com' || host.endsWith('.okta.com') || host.endsWith('.oktapreview.com'))
    return 'okta'
  if (host === 'accounts.google.com' && u.pathname.startsWith('/o/saml2')) return 'google'
  return 'saml'
}

/** Whether a SAML configuration names an identity provider (issuer, sign-in URL, certificate). */
export function samlIdPComplete(
  c: Pick<SamlConfig, 'idp_entity_id' | 'idp_sso_url' | 'idp_certificate'> | null | undefined
): boolean {
  return !!c && !!c.idp_entity_id.trim() && !!c.idp_sso_url.trim() && !!c.idp_certificate.trim()
}

/**
 * The method the tab opens on: the one in use (a saved SAML configuration
 * by its issuer, else OIDC when a provider exists), or none for a new setup.
 */
export function methodInUse(
  saml: SamlConfig | null | undefined,
  providers: IdentityProvider[] | null | undefined
): SSOMethod | '' {
  if (saml && saml.idp_entity_id.trim()) return samlVendorOf(saml.idp_entity_id)
  if ((providers ?? []).length > 0) return 'oidc'
  return ''
}

/** The PEM certificates in a stored certificate field. */
export function certificateCount(pem: string | null | undefined): number {
  return (pem ?? '').match(/-----BEGIN CERTIFICATE-----/g)?.length ?? 0
}

export interface SamlStepInput {
  /** The SAML address exists (sp-metadata has_address). */
  hasAddress: boolean
  /** The saved configuration (null: none yet). */
  saved: SamlConfig | null | undefined
  /** The form as edited (an import fills it before it is saved). */
  draft: SamlConfig
  /** A SAML change waits for an owner's approval. */
  pending: boolean
  /** The test sign-in passed with the draft values as they are now. */
  tested: boolean
}

export interface SamlStepStates {
  register: GuidedStepState
  idp: GuidedStepState
  test: GuidedStepState
  enable: GuidedStepState
}

export function samlStepStates({
  hasAddress,
  saved,
  draft,
  pending,
  tested,
}: SamlStepInput): SamlStepStates {
  const savedIdP = samlIdPComplete(saved)
  const live = !!saved?.enabled && savedIdP
  return {
    // The identity provider's side is known to be done once its metadata
    // has been saved here: before that, nothing on this side can tell.
    register: hasAddress && savedIdP ? 'done' : 'todo',
    idp: savedIdP || samlIdPComplete(draft) ? 'done' : 'todo',
    test: tested || live ? 'done' : 'todo',
    enable: pending ? 'waiting' : live ? 'done' : 'todo',
  }
}

/** Pending owner approvals by the step they belong to. */
export function pendingKinds(changes: SSOChange[] | null | undefined) {
  const kinds = new Set((changes ?? []).filter((c) => c.status === 'pending').map((c) => c.kind))
  return {
    saml: kinds.has('saml_config'),
    oidc: kinds.has('idp_create') || kinds.has('idp_update'),
    domain: kinds.has('domain_jit'),
  }
}

/** The OIDC providers (entra_id, okta, …) with a change that waits for an owner. */
export function pendingProviders(changes: SSOChange[] | null | undefined): Set<string> {
  const waiting = new Set<string>()
  for (const c of changes ?? []) {
    if (c.status !== 'pending') continue
    const provider =
      c.kind === 'idp_create'
        ? c.payload?.provider
        : c.kind === 'idp_update'
          ? c.payload?.target_provider
          : undefined
    if (typeof provider === 'string') waiting.add(provider)
  }
  return waiting
}

/**
 * The tenant app's page where an owner approves or refuses a waiting change
 * (server/pkg/weblink, SignInSSOApprovals). It approves nothing by itself.
 */
export function approvalUrl(appUrl: string | null | undefined): string | null {
  const base = (appUrl ?? '').trim().replace(/\/+$/, '')
  if (!/^https?:\/\//i.test(base)) return null
  return `${base}/settings/sign-in?tab=sso-approvals`
}

/** The OIDC step: done once an active provider exists. */
export function oidcStepState(
  providers: IdentityProvider[] | null | undefined,
  pending: boolean
): GuidedStepState {
  if (pending) return 'waiting'
  return (providers ?? []).some((p) => p.is_active) ? 'done' : 'todo'
}

export function domainStepState(
  domains: { status: string }[] | null | undefined,
  pending: boolean
): GuidedStepState {
  if ((domains ?? []).some((d) => d.status === 'verified')) return 'done'
  return pending ? 'waiting' : 'todo'
}

/**
 * The organization's sign-in page with its single sign-on offered. Built on
 * the tenant app's public address (APP_URL), never on the console's.
 */
export function testSignInUrl(appUrl: string | null | undefined, slug: string): string | null {
  const base = (appUrl ?? '').trim().replace(/\/+$/, '')
  if (!/^https?:\/\//i.test(base) || !slug) return null
  return `${base}/login?org=${encodeURIComponent(slug)}`
}
