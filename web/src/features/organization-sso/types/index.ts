/**
 * The organization's own sign-in settings, as
 * /api/v1/organization/settings/sso answers them. No answer carries a secret.
 */

export type SetupRefusal = 'set_by_platform' | 'locked'

export interface OrganizationSSOSetup {
  allowed: boolean
  reason: SetupRefusal | null
  /** Set while the platform administrator holds the connections locked. */
  locked: { at: string; reason: string } | null
}

export interface OrganizationSSOConnection {
  id: string
  provider: string
  name: string
  directory_id: string
  client_id: string
  domains: string[]
  on: boolean
  set_by: 'organization' | 'platform'
  can_sign_in: number
  members: number
  client_secret_expires_on: string | null
}

export interface OrganizationSSODraftTest {
  status: string
  by: string
  account: string
  workspace_domain: string | null
  at: string
  expires_at: string
}

export interface OrganizationSSODraft {
  id: string
  provider: string
  client_id: string
  directory_id: string
  client_secret_expires_on: string | null
  revision: number
  state: string
  prepared_by: string
  prepared_at: string
  test: OrganizationSSODraftTest | null
  sent_back_at: string | null
  replaces_connection_id: string | null
}

export interface OrganizationSSO {
  setup: OrganizationSSOSetup
  sso_required: boolean
  connections: OrganizationSSOConnection[]
  drafts: OrganizationSSODraft[]
  return_addresses: { entra_id: string; google_workspace: string }
  /** Sent to owners only. */
  turn_on?: { way: string }
}

export interface OrganizationSSORemoval {
  provider: string
  can_sign_in: number
  members: number
  may_lose_access: number
  ends_own_session: boolean
}

export interface OrganizationSSODisconnected {
  signed_out: number
  own_session_ended: boolean
}

/** The typed proof of a disconnect. */
export interface OrganizationSSOProof {
  totp?: string
  password?: string
}
