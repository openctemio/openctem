/**
 * Pure helpers of the "Pair a sensor" dialog (api docs/rfcs/RFC-052 §4).
 */

import { ApiClientError, getErrorMessage } from '@/lib/api/error-handler'
import type { Tr } from './format'
import type { SensorPairingView, StepUpMethod } from '@/lib/api/sensor-pairing-hooks'

/** Crockford base32 alphabet of pairing codes (no I, L, O, U). */
const CODE_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'
export const PAIRING_CODE_LENGTH = 8

/**
 * Normalises what the administrator typed the way the API does: case-folded,
 * dashes and spaces dropped, O read as 0 and I/L as 1. Null when it cannot
 * be a code (the API would answer the same uniform 404 anyway).
 */
export function normalizePairingCode(input: string): string | null {
  let out = ''
  for (const ch of input.toUpperCase()) {
    if (ch === '-' || ch === ' ' || ch === '\t') continue
    const c = ch === 'O' ? '0' : ch === 'I' || ch === 'L' ? '1' : ch
    if (!CODE_ALPHABET.includes(c)) return null
    out += c
  }
  return out.length === PAIRING_CODE_LENGTH ? out : null
}

/** "K7QM4ZTD" → "K7QM-4ZTD", as the sensor prints it. */
export function formatPairingCode(code: string): string {
  return code.length === PAIRING_CODE_LENGTH ? `${code.slice(0, 4)}-${code.slice(4)}` : code
}

/** "512 · tiger · violet · anchor" → { number: "512", words: [...] }. */
export function splitSas(sas: string | undefined): { number: string; words: string[] } | null {
  if (!sas) return null
  const parts = sas
    .split('·') // separator-ok: parses the SAS string the sensor prints
    .map((p) => p.trim())
    .filter(Boolean)
  if (parts.length < 2) return null
  return { number: parts[0], words: parts.slice(1) }
}

export function stepUpMethodOf(value: string | undefined): StepUpMethod {
  return value === 'totp' || value === 'password' || value === 'fresh_sign_in' ? value : 'password'
}

export interface GrantProfileOption {
  value: string
  label: string
  description: string
}

/**
 * Profiles an administrator may pick for a new sensor (RFC-052 §5.2). The
 * broad legacy grant is never offered: it exists only for sensors that
 * predate pairing. Every new sensor starts at trust level New whatever the
 * profile (passive work only, no credentials, no push ingest).
 */
export const GRANT_PROFILES: GrantProfileOption[] = [
  {
    value: 'internal-network-scanner',
    label: 'Internal network scanner',
    description: 'Scans and validation in the chosen zones; no credentials.',
  },
  {
    value: 'easm-external',
    label: 'External attack surface',
    description: 'Scans of internet-facing targets only; no private addresses, no credentials.',
  },
  {
    value: 'authenticated-scanner',
    label: 'Authenticated scanner',
    description: 'Like the internal scanner, and may receive scan credentials once trusted.',
  },
  {
    value: 'collector',
    label: 'Collector',
    description: 'Runs one connector; no target scanning.',
  },
  {
    value: 'scan-connector',
    label: 'Scanner connector',
    description:
      'Runs one connector to a scanner product your organization runs (the Tenable.sc connector): its syncs and its scans; no scanner of its own.',
  },
  {
    value: 'ci-runner',
    label: 'CI runner',
    description: 'Code scanning only; no network targets.',
  },
  {
    value: 'endpoint-agent',
    label: 'Endpoint',
    description: 'Inspects its own host only; no network targets.',
  },
]

/** The internal network scanner profile. */
export const INTERNAL_SCANNER_PROFILE = 'internal-network-scanner'

export const DEFAULT_GRANT_PROFILE = INTERNAL_SCANNER_PROFILE

/**
 * What a setup page says the new sensor is for. It changes only what the
 * approval proposes: the server takes the profile the approver submits.
 */
export type PairingPurpose = 'external-scanning'

/** The role the approval proposes for a purpose. */
export const PURPOSE_PROPOSALS: Record<PairingPurpose, { profile: string; integration: string }> = {
  // It fetches the results of a sensor outside the network and sends them in.
  'external-scanning': { profile: 'collector', integration: 'edge_sync' },
}

/** The purpose a link named, when it is one this console knows. */
export function pairingPurposeOf(value: string | null): PairingPurpose | undefined {
  return value === 'external-scanning' ? value : undefined
}

/** Profiles that take the one connector or tool the sensor runs. */
export const PARAMETERISED_PROFILES = ['collector', 'scan-connector']

/**
 * The profile value sent to the API: `<profile>:<integration>` when an
 * integration is named for a parameterised profile. Names are lower-case
 * tokens.
 */
export function grantProfileValue(profile: string, integration: string): string {
  if (!PARAMETERISED_PROFILES.includes(profile)) return profile
  const name = integration.trim().toLowerCase()
  return name ? `${profile}:${name}` : profile
}

/**
 * Profiles a person approving a pairing may trust in the same step: no
 * credentials (api sensordom.TrustableAtInteractiveApproval), the collector
 * included. The box is ticked by default for them. Every other profile
 * starts New and is promoted afterwards.
 */
export const TRUSTABLE_AT_APPROVAL = [
  'internal-network-scanner',
  'easm-external',
  'scan-connector',
  'ai-worker',
  'collector',
]

/** Profiles whose grant scans zone networks (the approval may set them up). */
export const ZONE_PROFILES = ['internal-network-scanner', 'authenticated-scanner', 'scan-connector']

/** The scope entry type of one network the approver stated. */
export function scopeTargetTypeOf(range: string): 'cidr' | 'ip_range' | 'ip_address' {
  if (range.includes('-')) return 'ip_range'
  if (range.includes('/')) return 'cidr'
  return 'ip_address'
}

export function validIntegrationName(name: string): boolean {
  return name.trim() === '' || /^[a-z0-9._-]{1,64}$/.test(name.trim().toLowerCase())
}

export const PAIRING_NOT_FOUND_MESSAGE =
  "Code not found or expired. The sensor's log shows its current code; with Docker: docker logs openctem-sensor"

/** A message for a failed pairing call, without leaking which case it was. */
export function pairingErrorMessage(err: unknown, fallback: string, tr?: Tr): string {
  const pick = (key: string, english: string) => (tr ? tr(key) : english)
  if (err instanceof ApiClientError || (err && typeof err === 'object' && 'statusCode' in err)) {
    const e = err as { statusCode?: number; code?: string; message?: string }
    if (e.statusCode === 404) return pick('sensors.pair.notFound', PAIRING_NOT_FOUND_MESSAGE)
    if (e.statusCode === 429)
      return pick(
        'sensors.pair.err.rateLimited',
        'Too many attempts. Wait a few minutes and try again.'
      )
    if (e.code === 'STEP_UP_FAILED')
      return pick(
        'sensors.pair.err.stepUpFailed',
        'Re-authentication failed. Check the code or password.'
      )
    if (e.code === 'STEP_UP_REQUIRED')
      return pick(
        'sensors.pair.err.stepUpRequired',
        'Re-authenticate to approve: enter your authenticator code or password.'
      )
    if (e.code === 'ORGANIZATION_MISMATCH')
      return pick(
        'sensors.pair.err.orgMismatch',
        'The organization changed since you reviewed this request. Enter the code again in the organization the sensor is meant for.'
      )
    if (e.code === 'REPAIR_NOT_ACKNOWLEDGED')
      return pick(
        'sensors.pair.err.repairNotAcknowledged',
        'This request replaces the key of an existing sensor (or adds a new one). Review it again and confirm which.'
      )
    if (e.code === 'FINGERPRINT_NOT_CONFIRMED')
      return pick('sensors.pair.err.fingerprint', 'Pick the fingerprint the sensor shows.')
    if (e.code === 'FINGERPRINT_MISMATCH')
      return pick(
        'sensors.pair.err.fingerprintMismatch',
        'That is not the fingerprint the sensor shows, so this request was closed and your administrators were told. If you started this sensor, it shows a new code in a moment: use that one.'
      )
    if (e.code === 'PAIRING_REPLACED')
      return pick('sensors.pair.err.replaced', 'The sensor asked again. Check the new code.')
    if (e.code === 'INVALID_RANGES')
      return pick('sensors.pair.err.invalidRanges', INVALID_RANGES_MESSAGE)
    if (e.statusCode === 503)
      return pick('sensors.pair.err.busy', 'Too many open pairing requests. Try again shortly.')
    if (e.statusCode === 403)
      return pick('sensors.pair.err.forbidden', 'You do not have permission to do this.')
    // Any other refusal: the server's own reason when it is safe to show,
    // never a bare "could not" that leaves the person to retry blind.
    return getErrorMessage(err, fallback)
  }
  return fallback
}

/** The networks a sensor scans were refused (shown under that field). */
export const INVALID_RANGES_MESSAGE =
  'Use private networks only: inside 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or fc00::/7, no wider than /8, and outside loopback, link-local and reserved space.'

/** Whether a refusal is about the networks the sensor scans. */
export function isRangesError(err: unknown): boolean {
  return (err as { code?: string } | null)?.code === 'INVALID_RANGES'
}

/**
 * Whether `next` is the same question asked again: the same sensor key, and
 * the approval would do the same thing. A request that replaces another
 * sensor, or none, that came another way or that may be trusted where the
 * first could not, is a new question and is reviewed from the start.
 */
export function repeatsRequest(next: SensorPairingView, first: SensorPairingView): boolean {
  return (
    !!first.key_fingerprint &&
    next.key_fingerprint === first.key_fingerprint &&
    (next.repair_sensor_id ?? '') === (first.repair_sensor_id ?? '') &&
    next.mode === first.mode &&
    !!next.trust_eligible === !!first.trust_eligible
  )
}

/** Whether the sensor asked again, so a newer request replaced this one. */
export function isReplacedError(err: unknown): boolean {
  return (err as { code?: string } | null)?.code === 'PAIRING_REPLACED'
}

/** Whole seconds until an ISO time (0 when past or unreadable). */
export function secondsUntil(iso: string | undefined, now: number): number {
  if (!iso) return 0
  const t = Date.parse(iso)
  return Number.isNaN(t) ? 0 : Math.max(0, Math.floor((t - now) / 1000))
}

export function formatCountdown(seconds: number): string {
  const m = Math.floor(seconds / 60)
  const s = seconds % 60
  return `${m}:${String(s).padStart(2, '0')}`
}

/**
 * How long ago a pairing request was made: a request much older than the
 * moment the operator started the sensor is a reason to stop and check.
 */
export function formatRequestAge(iso: string, now: number, tr: Tr): string {
  const t = Date.parse(iso)
  if (Number.isNaN(t)) return ''
  const minutes = Math.max(0, Math.floor((now - t) / 60_000))
  return minutes < 1
    ? tr('sensors.pair.fact.justNow')
    : tr('sensors.pair.fact.minutesAgo', undefined, { n: minutes })
}
