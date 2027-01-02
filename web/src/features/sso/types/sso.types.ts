/**
 * SSO Identity Provider Types
 *
 * Types for tenant-scoped SSO identity provider configuration
 */

import { identityProviderLabel } from '@/lib/identity-provider-label'

// ============================================
// PROVIDER TYPES
// ============================================

export type SSOProviderType = 'entra_id' | 'okta' | 'google_workspace'

export const SSO_PROVIDERS: {
  value: SSOProviderType
  label: string
  description: string
}[] = [
  {
    value: 'entra_id',
    label: identityProviderLabel('entra_id'),
    description: 'Azure Active Directory / Microsoft 365',
  },
  {
    value: 'okta',
    label: identityProviderLabel('okta'),
    description: 'Okta Identity Platform',
  },
  {
    value: 'google_workspace',
    label: identityProviderLabel('google_workspace'),
    description: 'Google Cloud Identity',
  },
]

export function getProviderLabel(provider: SSOProviderType): string {
  return identityProviderLabel(provider)
}

// ============================================
// IDENTITY PROVIDER ENTITY
// ============================================

export interface IdentityProvider {
  id: string
  tenant_id: string
  provider: SSOProviderType
  display_name: string
  client_id: string
  issuer_url: string
  tenant_identifier: string
  /** The domain the Entra ID directory was found by, when it was. */
  directory_domain?: string
  /** The stored client secret cannot be decrypted: sign-in is refused until it is entered again. */
  client_secret_unreadable?: boolean
  scopes: string[]
  allowed_domains: string[]
  auto_provision: boolean
  default_role: string
  is_active: boolean
  created_at: string
  updated_at: string
  created_by: string
}

// ============================================
// PUBLIC SSO PROVIDER INFO (for login page)
// ============================================

/**
 * A provider on the sign-in page: an OpenID Connect identity provider, or the
 * organization's SAML connection ('saml': `id` is the connection's address
 * key and the sign-in starts at /api/v1/auth/saml/<id>/login).
 */
export type SSOLoginProviderType = SSOProviderType | 'saml'

export interface SSOProviderInfo {
  id: string
  provider: SSOLoginProviderType
  display_name: string
}

// ============================================
// API REQUEST/RESPONSE TYPES
// ============================================

export interface CreateIdentityProviderRequest {
  provider: SSOProviderType
  display_name: string
  client_id: string
  client_secret: string
  issuer_url?: string
  tenant_identifier?: string
  directory_domain?: string
  scopes?: string[]
  allowed_domains?: string[]
  auto_provision?: boolean
  default_role?: string
}

export interface UpdateIdentityProviderRequest {
  display_name?: string
  client_id?: string
  client_secret?: string
  issuer_url?: string
  tenant_identifier?: string
  directory_domain?: string
  scopes?: string[]
  allowed_domains?: string[]
  auto_provision?: boolean
  default_role?: string
  is_active?: boolean
}

/** What a person sees before a sign-in page an organization entered itself. */
export interface SSOLeavingPage {
  /**
   * The short name the person came with, or the display name in a browser that
   * signed in to the organization before. Missing when neither is known.
   */
  organization?: string
  host: string
}

export interface SSOAuthorizeResponse {
  /** Set when that page comes first; no sign-in has started then. */
  leave?: SSOLeavingPage
  /** Kept in an HttpOnly cookie and sent back with the callback. */
  leaving?: string
  authorization_url: string
  state: string
  /** One-time secret kept in an HttpOnly cookie and sent back with the callback. */
  browser_binding: string
}

export interface SSOCallbackResponse {
  access_token: string
  refresh_token: string
  expires_in: number
  token_type: string
  user: {
    id: string
    email: string
    name: string
  }
  tenant_id: string
  tenant_slug: string
  /** The browser's new signed list of addresses that need no page. */
  left?: string
}

// ============================================
// DEFAULT ROLES
// ============================================

export const SSO_DEFAULT_ROLES = [
  { value: 'viewer', label: 'Viewer' },
  { value: 'remediator', label: 'Remediator' },
  { value: 'member', label: 'Member' },
] as const
