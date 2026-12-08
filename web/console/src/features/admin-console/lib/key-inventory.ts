import type { useTranslation } from '@/context/i18n-provider'
import type { PillTone } from '@/features/shared/components/tone-pill'
import type { KeyInventoryEntry, KeySource, KeyStatus } from '../types'

type T = ReturnType<typeof useTranslation>['t']

/** Display name of each inventory entry, by its stable id (en fallback). */
const KEY_NAMES: Record<string, string> = {
  encryption_key: 'Encryption key',
  fingerprint_key: 'Secret fingerprint key',
  credential_fingerprint_key: 'Leaked credential fingerprint key',
  session_key: 'Session signing key',
  oauth_state_key: 'Social sign-in state key',
  token_pepper: 'API token protection key',
  sensor_key_pepper: 'Sensor key protection key',
  ingest_sealing_key: 'Report sealing key',
  job_signing_key: 'Job signing key',
  job_signing_root: 'Job signing root',
  sensor_ca: 'Sensor certificate authority',
  sensor_pairing_key: 'Sensor pairing key',
  content_signing_key: 'Content signing key',
  template_signing_keys: 'Template signing keys',
  platform_ca: 'Platform certificate authority',
  saml_certificates: 'SAML sign-in certificates',
}

/** Plain-words purpose of each entry (en fallback; the API's text for an unknown id). */
const KEY_PURPOSES: Record<string, string> = {
  encryption_key:
    'Encrypts stored secrets (integration credentials, sign-in provider secrets, two-factor secrets). The keys marked "derived" come from it.',
  fingerprint_key: 'Recognises the same secret finding across scans.',
  credential_fingerprint_key: 'Recognises the same leaked credential, one key per organization.',
  session_key: 'Signs sign-in sessions.',
  oauth_state_key: 'Protects the return step of social sign-in.',
  token_pepper: 'Protects stored API keys, SCIM tokens and AI application tokens.',
  sensor_key_pepper: 'Protects stored sensor keys and pairing codes.',
  ingest_sealing_key: 'Seals uploaded scan reports until they are imported.',
  job_signing_key: 'Signs every job sent to sensors.',
  job_signing_root: 'Signs the list of job signing keys sensors accept.',
  sensor_ca: 'Issues the certificates sensors connect with.',
  sensor_pairing_key: 'Signs the pairing answer every sensor checks and keeps.',
  content_signing_key:
    'Signs content packs sent to sensors (one platform key, one key per organization).',
  template_signing_keys: 'Signs custom scan templates, one key per organization.',
  platform_ca: "Private certificate authority of the platform's own address.",
  saml_certificates:
    "Organizations' SAML identity provider certificates that sign-in answers are checked with.",
}

/** Why a key is never rotated: one sentence each. */
const NEVER_ROTATE_REASONS: Record<string, string> = {
  encryption_key:
    'Every stored secret and every derived key depends on it: changing it would make stored credentials unreadable and break paired sensors.',
  fingerprint_key:
    'It is the identity of every secret finding: changing it would make every known secret look new.',
  credential_fingerprint_key:
    'It is the identity of every leaked credential: changing it would make every known credential look new.',
}

export function keyName(t: T, e: Pick<KeyInventoryEntry, 'id'>): string {
  return t(`admin.trust.key.${e.id}.name`, KEY_NAMES[e.id] ?? e.id.replace(/_/g, ' '))
}

export function keyPurpose(t: T, e: Pick<KeyInventoryEntry, 'id' | 'purpose'>): string {
  return t(`admin.trust.key.${e.id}.purpose`, KEY_PURPOSES[e.id] ?? e.purpose)
}

export function neverRotateReason(t: T, e: Pick<KeyInventoryEntry, 'id'>): string {
  return t(
    `admin.trust.key.${e.id}.lock`,
    NEVER_ROTATE_REASONS[e.id] ??
      'Changing it would make stored data unreadable or unrecognisable, so it is never rotated.'
  )
}

export const STATUS_TONE: Record<KeyStatus, PillTone> = {
  healthy: 'success',
  expires_soon: 'warning',
  expired: 'destructive',
  unknown: 'muted',
}

export function statusLabel(t: T, s: KeyStatus): string {
  switch (s) {
    case 'healthy':
      return t('admin.trust.status.healthy', 'Healthy')
    case 'expires_soon':
      return t('admin.trust.status.expiresSoon', 'Expires soon')
    case 'expired':
      return t('admin.trust.status.expired', 'Expired')
    default:
      return t('admin.trust.status.unknown', 'Unknown')
  }
}

export function sourceLabel(t: T, s: KeySource): string {
  switch (s) {
    case 'generated':
      return t('admin.trust.source.generated', 'Generated')
    case 'environment':
      return t('admin.trust.source.environment', 'Set on the server')
    case 'console':
      return t('admin.trust.source.console', 'Set in a console')
    default:
      return t('admin.trust.source.derived', 'Derived from the encryption key')
  }
}

export function kindLabel(t: T, k: KeyInventoryEntry['kind']): string {
  switch (k) {
    case 'secret':
      return t('admin.trust.kind.secret', 'Secret key')
    case 'signing_key':
      return t('admin.trust.kind.signingKey', 'Signing key')
    case 'signature_root':
      return t('admin.trust.kind.root', 'Signature root')
    case 'certificate_authority':
      return t('admin.trust.kind.ca', 'Certificate authority')
    default:
      return t('admin.trust.kind.certificate', 'Certificates')
  }
}

/** Worst first, then the page's group order: what needs a look is on top. */
const STATUS_ORDER: Record<KeyStatus, number> = {
  expired: 0,
  expires_soon: 1,
  healthy: 2,
  unknown: 3,
}

export function sortEntries(items: KeyInventoryEntry[]): KeyInventoryEntry[] {
  return items
    .map((e, i) => ({ e, i }))
    .sort((a, b) => {
      const sa = a.e.configured ? STATUS_ORDER[a.e.status] : 4
      const sb = b.e.configured ? STATUS_ORDER[b.e.status] : 4
      return sa - sb || a.i - b.i
    })
    .map((x) => x.e)
}
