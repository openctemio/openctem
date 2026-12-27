/**
 * Credential API Mapper
 *
 * Maps API response to frontend types for compatibility with existing UI components
 */

import type { ApiCredential, ApiCredentialStats } from '../api/credential-api.types'
import type { Asset } from '@/features/assets'
import type { Status } from '@/features/shared/types'
import type { CriticalityLevel } from '@/lib/criticality'
import { SEVERITY_LEVELS, severityCounts } from '@/lib/severity'

// Map API state to frontend status
const stateToStatus: Record<string, Status> = {
  active: 'active',
  resolved: 'completed',
  accepted: 'inactive',
  false_positive: 'inactive',
}

// Map API severity to risk score
const severityToRiskScore: Record<string, number> = {
  critical: 95,
  high: 80,
  medium: 55,
  low: 30,
  info: 10,
}

/**
 * What the credential list shows about one leak. These are fields of the
 * credential-leak API, not asset properties, so they have a type of their
 * own instead of riding on an asset's property schema.
 */
export interface CredentialLeakDetails {
  /** The kind of source (data_breach, stealer_log); the page translates it. */
  source: string
  /** What the source is called (a breach service, a feed), or empty. */
  sourceName: string
  username: string
  /** When the leak happened (details.breach_date), empty when the import did not say. */
  leakDate: string
  /** The API severity as returned (critical, high, medium, low, info). */
  severity: string
  hasSecret: boolean
  secretMasked?: string
  hiddenFields?: string[]
  secretFingerprint?: string
  /** The API credential type (password, api_key, ...); the page translates it. */
  credentialType: string
}

/** The known credential types, for their translated labels (credentials.type.*). */
export const CREDENTIAL_TYPES = [
  'password',
  'api_key',
  'oauth_token',
  'ssh_key',
  'private_key',
  'database_cred',
  'cloud_cred',
  'session_token',
  'jwt_token',
  'certificate',
  'password_hash',
  'access_token',
  'refresh_token',
  'aws_key',
  'gcp_key',
  'azure_key',
  'jwt_secret',
  'encryption_key',
  'webhook_secret',
  'smtp_cred',
  'other',
] as const

/** A breach date from the import's details, as YYYY-MM-DD, or '' when absent or not a date. */
function breachDateOf(details: Record<string, unknown>): string {
  const raw = details.breach_date
  if (typeof raw !== 'string' || !raw) return ''
  const day = raw.split('T')[0]
  return Number.isNaN(new Date(day).getTime()) ? '' : day
}

/**
 * The kind and the name of a leak's source. The API says them apart; a row
 * from an older server has both in one text ("data_breach - HIBP").
 */
export function leakSourceOf(credential: ApiCredential): { kind: string; name: string } {
  const text = credential.source ?? ''
  if (credential.source_type)
    return { kind: credential.source_type, name: credential.source_name ?? '' }
  const cut = text.indexOf(' - ')
  return cut > 0
    ? { kind: text.slice(0, cut), name: text.slice(cut + 3) }
    : { kind: text, name: '' }
}

/** A credential leak shaped like an asset row, so the shared table components render it. */
export type CredentialLeakRow = Omit<Asset, 'metadata'> & { metadata: CredentialLeakDetails }

/**
 * Map API credential to an asset-shaped row for the shared table components.
 */
export function mapCredentialToAsset(credential: ApiCredential): CredentialLeakRow {
  const details = credential.details || {}

  // Extract context from details
  const username = (details.username as string) || ''
  const email = (details.email as string) || ''

  // Every field on the generated wire type is optional: swag emits no `required`
  // list for response structs, so the contract says any of these may be absent.
  // The Asset view model requires them, so defaults belong here rather than in a
  // hand-written type that simply asserted they are always present.
  const credType = credential.credential_type ?? ''
  const source = leakSourceOf(credential)
  const severity = credential.severity ?? ''
  const state = credential.state ?? ''
  const firstSeen = credential.first_seen_at ?? ''
  const lastSeen = credential.last_seen_at ?? ''

  return {
    id: credential.id ?? '',
    type: 'credential',
    name: credential.identifier ?? '',
    description: `${credType} from ${source.name || source.kind}`,
    // The severity as the API returned it; info has no asset-criticality twin.
    criticality: severity === 'info' || !severity ? 'none' : (severity as CriticalityLevel),
    status: stateToStatus[state] || 'active',
    scope: 'internal',
    exposure: 'public',
    riskScore: severityToRiskScore[severity] || 50,
    // A leak is one exposure at its own severity: the count and the breakdown
    // the asset sheet draws from it are the same one finding.
    findingCount: 1,
    findingSeverityCounts: (SEVERITY_LEVELS as readonly string[]).includes(severity)
      ? { [severity]: 1 }
      : {},
    metadata: {
      source: source.kind,
      sourceName: source.name,
      username: username || email,
      leakDate: breachDateOf(details),
      severity,
      // The API never returns the plaintext: only a mask and a keyed
      // fingerprint. The plaintext comes from POST /credentials/{id}/reveal.
      hasSecret: credential.has_secret ?? false,
      secretMasked: credential.secret_masked,
      hiddenFields: credential.hidden_fields,
      secretFingerprint: credential.secret_fingerprint,
      credentialType: credType,
    },
    tags: [],
    firstSeen,
    lastSeen,
    createdAt: firstSeen,
    updatedAt: lastSeen,
  }
}

/**
 * Map multiple API credentials to Assets
 */
export function mapCredentialsToAssets(credentials: ApiCredential[]): CredentialLeakRow[] {
  return credentials.map(mapCredentialToAsset)
}

/**
 * Extract stats from API response
 */
export function extractCredentialStats(stats: ApiCredentialStats | undefined) {
  if (!stats) {
    return {
      total: 0,
      active: 0,
      resolved: 0,
      accepted: 0,
      falsePositive: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
    }
  }

  return {
    total: stats.total,
    active: stats.by_state?.active || 0,
    resolved: stats.by_state?.resolved || 0,
    accepted: stats.by_state?.accepted || 0,
    falsePositive: stats.by_state?.false_positive || 0,
    ...severityCounts(stats.by_severity),
  }
}
