/**
 * CI tokens refused before they verified (GET /api/v1/ci/trust-refusals/unverified,
 * api RFC-051): per issuer, reason and cause, why the job's token was refused and
 * what fixes it. This is where an administrator sees the reason; the job's log
 * names it only for the organization's own CI server. Unknown reasons and causes get a generic
 * explanation, so a cause the server adds later is never shown as a raw code.
 */

import type { CITrustConfig, CIUnverifiedRefusal } from '../types'

/** A translator shaped like the console's `t()`. */
type Translate = (key: string, fallback: string, vars?: Record<string, string | number>) => string

export interface UnverifiedExplanation {
  /** Short title of the reason. */
  title: string
  /** What happened and how to fix it, in plain words. */
  fix: string
}

const REASON_TITLE: Record<string, string> = {
  no_configuration: 'No connection uses this address',
  keys_unavailable: 'Signing keys could not be fetched',
  not_verified: 'The token did not verify',
}

const UNKNOWN_REASON_TITLE = 'Refused before verification'

/** Fix texts per reason and cause ('' = the reason's generic fix). */
const FIX: Record<string, Record<string, string>> = {
  no_configuration: {
    '': 'No enabled connection uses the address {issuer}. Connect it, or correct the Issuer of the connection that should accept these jobs: it must equal the address in the token exactly.',
  },
  keys_unavailable: {
    '': 'The platform could not use the signing keys of {issuer}. Check that the platform can reach it, or paste its keys in the connection (Signing keys, Use keys I paste).',
    blocked_address:
      '{issuer} resolves to a private or blocked address. A platform administrator opens its range under System, Private networks; or paste its keys in the connection (Signing keys, Use keys I paste).',
    dns: 'The host name of {issuer} does not resolve to an address the platform connects to: the name does not resolve, or it resolves to a private network address that is not opened. Check the name; a platform administrator opens a private range under System, Private networks; or paste the keys in the connection.',
    tls: 'The platform does not trust the TLS certificate of {issuer} (often a private certificate authority). Add that authority to the platform, or paste the keys in the connection.',
    timeout:
      '{issuer} did not answer in time. Check the firewalls between the platform and the CI server, or paste the keys in the connection.',
    issuer_mismatch:
      'The discovery document of {issuer} names a different issuer. Set the Issuer of the connection to the exact address the CI server uses (for GitLab its external URL, with any port and path).',
    http_status:
      '{issuer} answered with an error for its discovery document or keys. Check that {issuer}/.well-known/openid-configuration opens from the platform.',
    key_not_found:
      'The token was signed with a key that {issuer} does not publish: a key rotation in progress, or a token from another server under this address. With pasted keys, paste the current keys.',
    unreachable:
      'The platform could not reach {issuer}. Check the network path from the platform, or paste the keys in the connection.',
    discovery_invalid:
      'The discovery document of {issuer} cannot be used: its key address is not https, is on another host, or the document is not valid JSON. For GitLab, check its external URL and the reverse proxy in front of it.',
  },
  not_verified: {
    '': 'The signature, audience or validity of the token could not be confirmed.',
    audience: 'The job asked for another audience than the connection expects.',
    expired:
      'The token had expired when the job exchanged it. Exchange it early in the job; a GitLab ID token expires with the job timeout.',
    not_yet_valid:
      'The token is not valid yet: the clocks of the CI server and the platform differ. Keep both in sync (NTP).',
    signature:
      'The signature does not match the keys of {issuer}: the token comes from another server under this address, or the keys changed.',
    lifetime:
      'The token is valid for more than 24 hours, which is refused. Use the short-lived job token of the CI provider.',
    claims:
      'The token lacks a required field (sub, jti or iat). Use the job ID token of the CI provider, not another kind of token.',
  },
}

const UNKNOWN_REASON_FIX =
  'The token was refused before it could be checked against a connection. Open the audit log for details.'

const DIFFERENCE: Record<string, string> = {
  trailing_slash: 'a trailing slash',
  case: 'upper and lower case',
  scheme: 'the scheme (it must be https)',
  host: 'the host name or port',
  path: 'the path (for example a GitLab under /gitlab)',
}

const plain: Translate = (_key, fallback, vars) =>
  Object.entries(vars ?? {}).reduce((s, [k, v]) => s.split(`{${k}}`).join(String(v)), fallback)

/** The token was refused for its audience. */
export function isWrongAudience(r: { reason?: string; cause?: string }): boolean {
  return r.reason === 'not_verified' && r.cause === 'audience'
}

const address = (issuer?: string) => (issuer ?? '').replace(/\/+$/, '')

/** The connections that use the CI address of a refusal. */
export function connectionsOf<T extends { issuer?: string }>(
  r: CIUnverifiedRefusal,
  configs: T[]
): T[] {
  return configs.filter((c) => !!r.issuer && address(c.issuer) === address(r.issuer))
}

/** Jobs refused for their token, against the last accepted job of the connection. */
export interface SignedRefusals {
  /** Refused after the last accepted job: something is wrong now. */
  now: CIUnverifiedRefusal[]
  /** Refused before it: over. */
  before: CIUnverifiedRefusal[]
}

/** A refusal older than this no longer counts. */
const SIGNED_REFUSAL_DAYS = 7

/**
 * The signed refusals of the given connections (tokens a job of that CI server
 * really sent) seen in the last 7 days. A connection that is off counts none.
 * With several connections on one address a refusal is over only when each of
 * them accepted a job after it.
 */
export function signedRefusals(
  list: CIUnverifiedRefusal[],
  configs: Pick<CITrustConfig, 'issuer' | 'enabled' | 'last_used_at'>[],
  now: number
): SignedRefusals {
  const out: SignedRefusals = { now: [], before: [] }
  const on = configs.filter((c) => c.enabled !== false)
  for (const r of list) {
    const last = Date.parse(r.last_seen ?? '')
    if (!r.signed || !(last >= now - SIGNED_REFUSAL_DAYS * 86_400_000)) continue
    const users = connectionsOf(r, on)
    if (users.length === 0) continue
    const over = users.every((c) => !!c.last_used_at && Date.parse(c.last_used_at) > last)
    ;(over ? out.before : out.now).push(r)
  }
  return out
}

/** How many, and since when. */
export function refusedSince(list: CIUnverifiedRefusal[]): { count: number; since: string } {
  return list.reduce<{ count: number; since: string }>(
    (a, r) => ({
      count: a.count + (r.count ?? 0),
      since:
        !a.since || Date.parse(r.first_seen ?? '') < Date.parse(a.since)
          ? (r.first_seen ?? '')
          : a.since,
    }),
    { count: 0, since: '' }
  )
}

/** The title and fix of a refusal; translated when `t` is given. */
export function explainUnverified(
  r: { reason?: string; cause?: string; issuer?: string },
  { t = plain }: { t?: Translate } = {}
): UnverifiedExplanation {
  const reason = r.reason ?? ''
  const cause = r.cause ?? ''
  const vars = {
    issuer: r.issuer || t('scans.ci.unverified.noIssuer', 'the issuer'),
  }
  const fixes = FIX[reason]
  const title = isWrongAudience(r)
    ? t('scans.ci.unverified.reason.audience', 'Wrong audience')
    : REASON_TITLE[reason]
      ? t(`scans.ci.unverified.reason.${reason}`, REASON_TITLE[reason])
      : t('scans.ci.unverified.reason.unknown', UNKNOWN_REASON_TITLE)
  if (!fixes) return { title, fix: t('scans.ci.unverified.fix.unknown', UNKNOWN_REASON_FIX, vars) }
  const known = cause && fixes[cause] ? cause : ''
  const key = known
    ? `scans.ci.unverified.fix.${reason}.${known}`
    : `scans.ci.unverified.fix.${reason}`
  return { title, fix: t(key, fixes[known], vars) }
}

/** How the token's issuer differs from the nearest configured one, '' when unknown. */
export function differenceText(difference: string | undefined, t: Translate = plain): string {
  const d = difference ?? ''
  return DIFFERENCE[d] ? t(`scans.ci.unverified.difference.${d}`, DIFFERENCE[d]) : ''
}

/** Every reason and cause the console explains (for the i18n completeness test). */
export const UNVERIFIED_KEYS: string[] = [
  ...Object.keys(REASON_TITLE).map((r) => `scans.ci.unverified.reason.${r}`),
  'scans.ci.unverified.reason.unknown',
  'scans.ci.unverified.fix.unknown',
  'scans.ci.unverified.noIssuer',
  ...Object.entries(FIX).flatMap(([r, causes]) =>
    Object.keys(causes).map((c) =>
      c ? `scans.ci.unverified.fix.${r}.${c}` : `scans.ci.unverified.fix.${r}`
    )
  ),
  ...Object.keys(DIFFERENCE).map((d) => `scans.ci.unverified.difference.${d}`),
]

/** The English text of every key above (written into the en dictionary). */
export function unverifiedEnglish(): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [r, v] of Object.entries(REASON_TITLE)) out[`scans.ci.unverified.reason.${r}`] = v
  out['scans.ci.unverified.reason.unknown'] = UNKNOWN_REASON_TITLE
  out['scans.ci.unverified.fix.unknown'] = UNKNOWN_REASON_FIX
  out['scans.ci.unverified.noIssuer'] = 'the issuer'
  for (const [r, causes] of Object.entries(FIX))
    for (const [c, v] of Object.entries(causes))
      out[c ? `scans.ci.unverified.fix.${r}.${c}` : `scans.ci.unverified.fix.${r}`] = v
  for (const [d, v] of Object.entries(DIFFERENCE)) out[`scans.ci.unverified.difference.${d}`] = v
  return out
}
