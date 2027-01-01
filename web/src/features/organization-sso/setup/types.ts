/**
 * The draft of an organization's own sign-in, under
 * /api/v1/organization/settings/sso/drafts. No answer carries the secret.
 */

import type { ReplyProvider } from '../lib/parse-reply'
import type { OrganizationSSO, OrganizationSSODraft, OrganizationSSODraftTest } from '../types'

export type SSOProvider = ReplyProvider

export const PROVIDER_LABEL: Record<SSOProvider, string> = {
  entra_id: 'Microsoft',
  google_workspace: 'Google Workspace', // i18n-ok: product name
}

export type DraftTest = OrganizationSSODraftTest
export type Draft = OrganizationSSODraft

export interface DraftValues {
  client_id: string
  /** Left out: the stored secret stays. */
  client_secret?: string
  /** Microsoft only. */
  directory_id?: string
  client_secret_expires_on?: string
}

/** How an owner proves who they are at the turn-on. Sent to owners only. */
export type TurnOnWay = NonNullable<OrganizationSSO['turn_on']> & {
  // `way` is `code`, `set_up` or `platform`.
  /**
   * What comes before the authenticator setup: `password`, `sign_in` or `mail`.
   * With `code`: `mail` means the account has no password (new phone).
   */
  first?: string | null
  sign_in_first?: boolean
  /** Why a setup code of the platform administrator is needed. */
  reason?: string | null
  another_owner_can?: boolean
}

export interface DraftReview {
  provider: SSOProvider
  client_id: string
  directory_id: string
  revision: number
  prepared_by: { name: string; role: string }
  prepared_at: string
  test: DraftTest | null
  /** The client id in use today, null when nothing is replaced. */
  replaces: string | null
  members: number
  sso_required: boolean
  new_people: { domains: string[]; role: string }
  /** What the replaced connection keeps, null when nothing is replaced. */
  kept?: {
    /** Empty: no narrowing. */
    domains: string[] | null
    auto_provision: boolean
    role: string
    on: boolean
  } | null
  /** Sent back with the turn-on: nothing changes between the look and the act. */
  seen: string
}
