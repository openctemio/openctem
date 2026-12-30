/**
 * Verified Domains types.
 *
 * A verified domain is a DNS-TXT proof that a tenant owns an email domain.
 * Once verified, email-domain SSO auto-join can be safely gated to people
 * whose address is at a domain the tenant controls.
 *
 * Backend: /api/v1/admin/tenants/{tenantId}/sso/verified-domains (platform
 * administrator, per organization; RFC-022).
 */

export type VerifiedDomainStatus = 'pending' | 'verified' | 'failed'

/** The DNS TXT record the admin must publish to prove ownership. */
export interface VerifiedDomainInstructions {
  /** FQDN the TXT record lives at, e.g. `_openctem-verify.acme.com`. */
  host: string
  /** Record type — always `TXT` today. */
  type: string
  /** The TXT value, e.g. `openctem-domain-verification=<token>`. */
  value: string
}

export interface VerifiedDomain {
  id: string
  domain: string
  status: VerifiedDomainStatus
  /** Present while the domain is unverified so the record can be (re)copied. */
  instructions?: VerifiedDomainInstructions
  verified_at?: string | null
  last_checked_at?: string | null
  created_at: string
  updated_at?: string
  /**
   * Another organization also held this domain verified for SSO when domain
   * claims became exclusive (one organization per SSO domain). Both keep
   * working until a platform administrator removes one of the claims.
   */
  claim_conflict?: boolean
  /** SSO admits new people on this domain (just-in-time provisioning, RFC-058). */
  jit_enabled?: boolean
  /** Their role: viewer or member; absent = the identity provider default. */
  jit_role?: DomainJITRole
}

export type DomainJITRole = 'viewer' | 'remediator' | 'member'

/** PATCH .../sso/verified-domains/{id} */
export interface UpdateDomainJITRequest {
  jit_enabled: boolean
  /** '' = the identity provider default. */
  jit_role: DomainJITRole | ''
}

/** GET list response is wrapped in a `verified_domains` envelope. */
export interface VerifiedDomainListResponse {
  verified_domains: VerifiedDomain[]
}

export interface CreateVerifiedDomainRequest {
  domain: string
}
