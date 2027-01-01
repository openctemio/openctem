/**
 * Human text for every scope code the API returns (RFC-054 §6.1, §6.5).
 *
 * - Refusal codes (lower case) say why a target may not be probed; they come
 *   with POST /scope/check results, `TARGET_OUT_OF_SCOPE` error details and
 *   the attribution view.
 * - Error codes (upper case) refuse a scope change (create, approve, widen).
 * - Fix actions are what the caller may do about a refusal.
 *
 * Each has an i18n key (en + vi catalogs) and an English fallback. A code the
 * web does not know falls back to the server's message, never to the raw
 * code, so a new server code still reads as a sentence.
 */

export type Translate = (
  key: string,
  fallback?: string,
  vars?: Record<string, string | number>
) => string

/** Refusal codes (§6.5), with a short label and a sentence. */
export const SCOPE_REFUSAL_TEXT = {
  invalid_target: {
    label: 'Not a valid target',
    message:
      'Not a valid scan target here: malformed, loopback, link-local, cloud metadata, or a private address outside every scan zone.',
  },
  not_one_target: {
    label: 'Not one target',
    message:
      'Write one target per entry: an address, range, name or URL, without a comma or a space in its host or port.',
  },
  deny_list: {
    label: 'Not allowed by the platform',
    message:
      'The platform does not allow this target. For a government or military domain, your platform administrator can grant an exception.',
  },
  excluded: {
    label: 'Excluded',
    message: 'An active scope exclusion covers this target.',
  },
  rejected: {
    label: 'Marked not ours',
    message: 'Your organization marked this name, or a name above it, as not yours.',
  },
  needs_review: {
    label: 'Needs review',
    message: "This asset's ownership is waiting for review.",
  },
  candidate: {
    label: 'Candidate',
    message: 'This asset is a discovery candidate; its ownership is not confirmed.',
  },
  dependency: {
    label: 'Third-party infrastructure',
    message:
      'This name runs on third-party infrastructure; only passive and takeover checks apply.',
  },
  monitor_only: {
    label: 'Watch only',
    message: 'This asset is watched passively only.',
  },
  wildcard_only: {
    label: 'Wildcard DNS only',
    message:
      'This name resolves only through a wildcard DNS record; it is watched passively until a person confirms it or it resolves without the wildcard.',
  },
  provider_address: {
    label: "Provider's shared address",
    message:
      "This address is a provider's shared infrastructure, used by its other customers too. Your organization holds such scope entries until someone answers them on the Scope page (move out of scope or keep scanning).",
  },
  guardrailed: {
    label: 'Held by a platform guardrail',
    message:
      'No scope entry covers this asset and a platform guardrail keeps it passive (shared or unknown network, shared hosting, or a name outside your domains). Add its exact scope entry to scan it.',
  },
  low_impact: {
    label: 'Low-impact checks only',
    message:
      'No scope entry covers this asset, so it gets low-impact checks only, and this job goes beyond them. Add it to scope for the full scan.',
  },
  web_ports_only: {
    label: 'Web ports only',
    message:
      'An address this name resolves to is not in scope, so a port scan of the name reaches only the web ports. Add the address to scope for a full port scan.',
  },
  no_entry: {
    label: 'Not in scope',
    message: 'No scope entry covers this target.',
  },
  entry_pending: {
    label: 'Waiting for approval',
    message: 'The scope entry that covers this target is waiting for approval.',
  },
  entry_expired: {
    label: 'Entry expired',
    message: 'The scope entry that covered this target has expired.',
  },
  entry_inactive: {
    label: 'Entry deactivated',
    message: 'The scope entry that covers this target is deactivated.',
  },
  tier_exceeds: {
    label: 'Tier too high',
    message: "The scope entries covering this target do not allow this probe's tier.",
  },
  proof_required: {
    label: 'Proof needed',
    message: 'This probe needs a verified domain of your organization.',
  },
  out_of_data_scope: {
    label: 'Outside your data scope',
    message: 'This asset is outside your data scope.',
  },
  not_an_asset: {
    label: 'Not one of your assets',
    message: 'You may scan only assets in your data scope.',
  },
  zone_none: {
    label: 'No scan zone',
    message: 'No scan zone covers this private target.',
  },
  unresolved: {
    label: 'Does not resolve',
    message:
      'This name does not resolve in DNS from the platform or from any of your sensors. Fix its DNS record, run a resolve step on a sensor that can resolve it, or scan its address.',
  },
  vantage_out_of_scope: {
    label: 'Internal address not allowed',
    message:
      'A sensor resolves this name to a private address your organization excluded or rejected; it is not scanned.',
  },
  zone_no_sensor: {
    label: 'Zone has no sensor',
    message: 'The scan zone of this target has no sensors.',
  },
  zone_sensor_no_private: {
    label: 'Host does not allow internal scans',
    message: "The sensor's host does not allow internal scans yet.",
  },
  zone_sensor_new: {
    label: 'Sensor may not scan yet',
    message: 'The sensors of this scan zone are new and only look, they do not scan.',
  },
  ambiguous_zone: {
    label: 'In several zones',
    message: 'Several scan zones cover this address. Pick the zone for this scan.',
  },
  zone_sensor_mismatch: {
    label: 'Wrong sensor for the zone',
    message: "The chosen sensor is not in this target's scan zone.",
  },
  program_platform: {
    label: 'Program target',
    message:
      "Shared sensors never probe bug-bounty program targets; use your organization's sensors.",
  },
  constrained: {
    label: 'Limited entry',
    message:
      'The scope entries covering this target are limited to some ports or a path, and this job could reach others.',
  },
} as const satisfies Record<string, { label: string; message: string }>

export type ScopeRefusalCode = keyof typeof SCOPE_REFUSAL_TEXT
export const SCOPE_REFUSAL_CODES = Object.keys(SCOPE_REFUSAL_TEXT) as ScopeRefusalCode[]

/** Error codes of the scope write routes (§6.1, §6.7, §8) and the scan gate. */
export const SCOPE_ERROR_TEXT = {
  EXCLUSION_REACHES_OUTSIDE_SCOPE:
    'Whether this rule reaches assets you cannot see could not be checked. Try again, or ask someone with access to all assets.',
  SCOPE_ENTRY_NEEDS_FULL_ACCESS: 'Changing this entry needs access to all assets.',
  SCOPE_REQUEST_DELETE_INSTEAD:
    'This entry waits for approval. Delete it to take your request back.',
  SCOPE_SETTINGS_NEED_FULL_ACCESS: 'Changing the scope settings needs access to all assets.',
  PUBLIC_SUFFIX:
    'A public suffix (such as com.vn or azurewebsites.net) is shared by many organizations and cannot be a scope entry. Enter a domain your organization registered.',
  DENY_LIST: 'The platform does not allow this target as a scope entry.',
  GOVERNMENT_NAME:
    'Government and military domains are blocked on this installation. Your platform administrator can grant an exception.',
  SHARED_CODE_HOST:
    'This code host is shared by many organizations. Name your own namespace, such as github.com/your-org/*.',
  CIDR_TOO_LARGE:
    'This public address range is larger than the platform allows. Split it into smaller ranges.',
  SCOPE_WILDCARD_NOT_ALLOWED:
    'This kind of scope entry takes no wildcard. Name one exact value, or add a domain such as *.example.com.',
  SCOPE_TARGET_TYPE_RETIRED:
    'This type cannot be a scope entry. Add the domain, address or network that serves it.',
  ONE_OFF_TOO_LONG: 'A one-off entry cannot last longer than your organization allows.',
  ONE_OFF_DISABLED: 'Your organization does not allow one-off scope entries.',
  REASON_REQUIRED: 'Say why this target may be probed. The reason is kept in the audit log.',
  REQUEST_NOT_ALLOWED: 'Your organization does not accept scope requests from members.',
  REQUEST_MUST_BE_ONE_OFF: 'A request must expire. Choose how many days it lasts.',
  REQUEST_MUST_BE_SINGLE:
    'A request covers one name or address. Wildcards and ranges need an approver.',
  REQUEST_TIER: 'A request cannot ask for intrusive (T2) probes.',
  INTRUSIVE_TOO_LONG:
    'An intrusive (T2) entry cannot last longer than your organization allows. An owner sets the limit in Scope settings.',
  INTRUSIVE_NEEDS_EXPIRY:
    'Intrusive (T2) entries must expire in your organization (an owner may allow permanent ones) and need an approval.',
  WIDENING_NEEDS_APPROVER: 'Only a scope approver can widen what may be probed.',
  ENTRY_SELF_APPROVAL: 'You requested this change, so another approver must approve it.',
  SELF_APPROVAL_NOT_ALLOWED:
    'You can approve your own entry only as an owner, and only when nobody else can approve it. Ask one of the approvers listed on the entry.',
  SELF_APPROVAL_REASON_REQUIRED:
    'Say why this entry may take effect without a second person. The reason is kept in the audit log.',
  SELF_APPROVAL_NEEDS_TOTP:
    'Approving your own entry needs a code from your authenticator app. Turn on two-factor authentication in your account first.',
  SELF_APPROVAL_INVALID_CODE:
    'That code is wrong or was already used. Wait for your authenticator to show a new one.',
  REMINDER_TOO_SOON: 'The approvers were reminded less than an hour ago.',
  ENTRY_ALREADY_APPROVED: 'You already approved this entry.',
  ENTRY_NOT_PENDING: 'This entry is not waiting for approval any more.',
  ENTRY_EXPIRED: 'This entry expired. Renew it with a new expiry instead.',
  ENTRY_REJECTED: 'This entry was rejected. Create a new one if it is still needed.',
  CI_TRUST_MANAGED:
    'A CI/CD connection keeps this entry in scope. Open that connection to block the repository or change its rules, or add an exclusion.',
  ENTRY_SUPERSEDED: 'This entry was replaced by a new entry. Change the new entry instead.',
  ENTRY_NOT_REPLACEABLE:
    'Only an entry in effect can have its pattern replaced. Remove this one and add a new entry instead.',
  REPLACEMENT_PENDING:
    'A replacement of this entry is already waiting for approval. Approve, reject or delete it first.',
  REPLACE_SAME_PATTERN: 'The new pattern is the same as the current one.',
  REPLACE_REASON_REQUIRED: 'Say why the pattern changes. The reason is kept in the audit log.',
  STEP_UP_REQUIRED: 'Confirm your identity to make this change.',
  STEP_UP_UNAVAILABLE:
    'This change needs you to confirm your identity, and your account has no way to do that here. Sign out and sign in again, then retry.',
  PROOF_REQUIRED:
    'These targets need a verified domain of your organization for this kind of scan. Verify the domain, or run the scan on your own sensor.',
  TARGET_OUT_OF_SCOPE: 'Some targets may not be scanned. See each target for the reason.',
  WILDCARD_TARGET:
    'This wildcard cannot be a scan target: write *.example.com for a domain your organization may scan (not a public suffix or a shared provider domain), in the targets rather than the scanner settings.',
  TARGET_SELECTOR_UNAVAILABLE:
    'The *.domain or address range targets could not be read from the inventory, so the run was not started. Try again.',
  SCOPE_ENTRY_CHANGED:
    'Somebody else changed this in the meantime, so your change was not saved. You now see the current state. Check it and make your change again if it is still needed.',
  SCOPE_ENTRY_EXISTS:
    'Your organization already has this scope entry. Find it in the scope list instead of adding it again.',
  SCOPE_EXCLUSION_EXISTS:
    'Your organization already has this exclusion. Find it in the Out of scope list instead of adding it again.',
  SCOPE_EXCLUSION_COUNT_TIMEOUT:
    'Counting the matching assets took too long. Try again, or ask for fewer exclusions at once.',
  SCOPE_EXCLUSION_MATCH_TIMEOUT:
    'Counting the matching assets took too long, so nothing was saved. Try again, or use a narrower exclusion.',
  PROVIDER_SHARED_RANGE:
    "This range is a provider's shared infrastructure, used by its other customers too. A review rule never adds it to scope.",
  PROVIDER_NOT_LISTED: 'No scope entry of this provider is waiting for an answer any more.',
} as const satisfies Record<string, string>

export type ScopeErrorCode = keyof typeof SCOPE_ERROR_TEXT
export const SCOPE_ERROR_CODES = Object.keys(SCOPE_ERROR_TEXT) as ScopeErrorCode[]

/** Fix actions (§6.5) as button labels. */
export const SCOPE_FIX_TEXT = {
  add_entry: 'Add to scope',
  allow_temporarily: 'Allow for {days} days',
  request_access: 'Request access',
  approve_entry: 'Approve the entry',
  renew_entry: 'Renew for {days} days',
  activate_entry: 'Activate the entry',
  remove_exclusion: 'Review the exclusion',
  review_asset: 'Review ownership',
  verify_domain: 'Verify {domain}',
  use_tenant_sensor: 'Use your own sensor',
  add_zone: 'Set up a scan zone',
  contact_support: 'Contact support',
  raise_tier: 'Raise the tier',
} as const satisfies Record<string, string>

export type ScopeFixAction = keyof typeof SCOPE_FIX_TEXT
export const SCOPE_FIX_ACTIONS = Object.keys(SCOPE_FIX_TEXT) as ScopeFixAction[]

function has<T extends object>(obj: T, key: string): key is Extract<keyof T, string> {
  return Object.prototype.hasOwnProperty.call(obj, key)
}

export function isScopeRefusalCode(code: unknown): code is ScopeRefusalCode {
  return typeof code === 'string' && has(SCOPE_REFUSAL_TEXT, code)
}

export function isScopeErrorCode(code: unknown): code is ScopeErrorCode {
  return typeof code === 'string' && has(SCOPE_ERROR_TEXT, code)
}

/** Short label of a refusal code ("Not in scope"). */
export function scopeRefusalLabel(t: Translate, code: string | undefined): string {
  if (!isScopeRefusalCode(code)) return t('scope.refusal.label.unknown', 'Refused')
  return t(`scope.refusal.label.${code}`, SCOPE_REFUSAL_TEXT[code].label)
}

/**
 * The sentence for a refusal code. Unknown codes use the server's message,
 * or a generic sentence.
 */
export function scopeRefusalMessage(
  t: Translate,
  code: string | undefined,
  serverMessage?: string
): string {
  if (isScopeRefusalCode(code)) {
    return t(`scope.refusal.message.${code}`, SCOPE_REFUSAL_TEXT[code].message)
  }
  return serverMessage || t('scope.refusal.message.unknown', 'This target may not be scanned.')
}

/** The message for a scope error code, or `undefined` for other codes. */
export function scopeErrorText(t: Translate, code: string | undefined): string | undefined {
  if (!isScopeErrorCode(code)) return undefined
  return t(`scope.error.${code}`, SCOPE_ERROR_TEXT[code])
}

/** Button label of a fix action. */
export function scopeFixLabel(
  t: Translate,
  fix: { action?: string; days?: number; domain?: string; pattern?: string }
): string {
  const action = fix.action ?? ''
  const vars = { days: fix.days ?? 7, domain: fix.domain ?? fix.pattern ?? '' }
  if (!has(SCOPE_FIX_TEXT, action)) return action.replace(/_/g, ' ')
  return t(`scope.fix.${action}`, SCOPE_FIX_TEXT[action as ScopeFixAction], vars)
}

/** Somebody else changed the entry or exclusion first; nothing was saved. */
export function isScopeEntryChanged(err: unknown): boolean {
  return (err as { code?: unknown } | null | undefined)?.code === 'SCOPE_ENTRY_CHANGED'
}

/**
 * The human message of an error thrown by the API client: a known scope
 * code's sentence first, then the server's message, then `fallback`.
 */
export function scopeErrorMessage(t: Translate, err: unknown, fallback: string): string {
  const e = err as { code?: unknown; message?: unknown } | null | undefined
  const known = scopeErrorText(t, typeof e?.code === 'string' ? e.code : undefined)
  if (known) return known
  if (e && typeof e.message === 'string' && e.message) return e.message
  return fallback
}

/**
 * The existing row a 409 SCOPE_ENTRY_EXISTS / SCOPE_EXCLUSION_EXISTS names
 * (always the caller's own organization's), or null for any other error.
 */
export interface ScopeDuplicate {
  kind: 'entry' | 'exclusion'
  id: string
  status: string
}

export function scopeDuplicateOf(err: unknown): ScopeDuplicate | null {
  const e = err as { code?: unknown; details?: unknown } | null | undefined
  const kind =
    e?.code === 'SCOPE_ENTRY_EXISTS'
      ? 'entry'
      : e?.code === 'SCOPE_EXCLUSION_EXISTS'
        ? 'exclusion'
        : null
  const d = e?.details as { id?: unknown; status?: unknown } | undefined
  if (!kind || typeof d?.id !== 'string' || !d.id || typeof d.status !== 'string') return null
  return { kind, id: d.id, status: d.status }
}

/** What an existing entry or exclusion is, by kind and status ({pattern}). */
export const SCOPE_EXISTING_TEXT: Record<string, string> = {
  'entry.pending':
    '{pattern} is already in your scope list and is waiting for approval. It authorizes nothing until it is approved.',
  'entry.pendingOpen':
    '{pattern} was added earlier and still waits for an approval your organization no longer requires. Put it in effect to use it.',
  'entry.active': '{pattern} is already in scope.',
  'entry.inactive':
    '{pattern} is already in your scope list but deactivated. Activate it instead of adding it again.',
  'entry.expired':
    '{pattern} is already in your scope list but expired. Renew it instead of adding it again.',
  'entry.rejected':
    '{pattern} was added before and rejected. Remove the rejected entry to add it again.',
  'entry.unknown': '{pattern} is already in your scope list.',
  'exclusion.pending':
    '{pattern} is already out of scope and is waiting for approval. Scans still reach it until it is approved.',
  'exclusion.pendingOpen':
    '{pattern} was put out of scope earlier and still waits for an approval your organization no longer requires. Put it in effect to use it.',
  'exclusion.active': '{pattern} is already out of scope.',
  'exclusion.inactive':
    '{pattern} is already in the Out of scope list but lifted. Activate it instead of adding it again.',
  'exclusion.expired':
    '{pattern} is already in the Out of scope list but its end date passed. Open it and set a new end date.',
  'exclusion.rejected':
    '{pattern} was put out of scope before and rejected. Remove the rejected exclusion to add it again.',
  'exclusion.unknown': '{pattern} is already in the Out of scope list.',
}
