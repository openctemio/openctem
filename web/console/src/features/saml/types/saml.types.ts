/** SAML 2.0 SP configuration (RFC-009) — mirrors the API samlConfigView. */
export interface SamlConfig {
  /** The connection; read-only, absent before the first save. */
  id?: string
  idp_entity_id: string
  idp_sso_url: string
  idp_certificate: string
  allowed_domains: string[]
  default_role: string
  auto_provision: boolean
  enabled: boolean
  /** When the stored IdP certificate expires (RFC 3339); read-only. */
  certificate_not_after?: string
  /**
   * An older configuration that still lets the email find an account when the
   * identity provider sends no persistent NameID; saving it ends that. Read-only.
   */
  legacy_email_match?: boolean
}

/** What a save sends. */
export interface SamlConfigSave extends SamlConfig {
  /**
   * The person did not turn it on or off: the server ignores `enabled` and keeps what
   * is stored, which may have changed since this page read it.
   */
  enabled_unchanged: boolean
}

/** A blank config for the "not configured yet" form state. */
export const emptySamlConfig: SamlConfig = {
  idp_entity_id: '',
  idp_sso_url: '',
  idp_certificate: '',
  allowed_domains: [],
  default_role: 'viewer',
  auto_provision: true,
  enabled: false,
}
