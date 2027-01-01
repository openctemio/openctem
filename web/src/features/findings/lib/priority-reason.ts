/**
 * The priority classifier's reason, in the page's language.
 *
 * The API sends `priority_class_reason` as English text built by the server's
 * classifier (server/pkg/domain/vulnerability/priority.go): one base sentence,
 * then notes joined by a middle dot (a raised floor, the ownership cap, ...). Each
 * part with a known shape is worded from the catalog (`findings.priorityReason.*`)
 * with its values (severity, EPSS, criticality) kept; a part this build does not
 * know, such as a tenant rule's own reason, is shown as written.
 */
import { defaultLocale, getDictionary, translate, type TranslateVars } from '@/lib/i18n'

type T = (key: string, fallback?: string, vars?: TranslateVars) => string

const enT: T = (key, fallback, vars) => translate(getDictionary(defaultLocale), key, fallback, vars)

const K = 'findings.priorityReason.'

/** "EPSS 12.3%" or "EPSS 12.3% (top 5%)". */
const EPSS = String.raw`EPSS ([\d.]+%)(?: \(top ([\d.]+%)\))?`
const WORD = String.raw`([A-Za-z]+)`

type Rule = {
  re: RegExp
  key: string
  en: string
  vars?: (m: RegExpExecArray, t: T) => TranslateVars
}

function severity(word: string, t: T): string {
  const w = word.toLowerCase()
  return t(`severity.${w}`, w.charAt(0).toUpperCase() + w.slice(1))
}

function criticality(word: string, t: T): string {
  const w = word.toLowerCase()
  return t(`criticality.${w}`, w.charAt(0).toUpperCase() + w.slice(1))
}

function epss(m: RegExpExecArray, t: T, at = 1): string {
  const value = m[at]
  const top = m[at + 1]
  return top
    ? t(`${K}epssTop`, 'EPSS {value} (top {top})', { value, top })
    : t(`${K}epss`, 'EPSS {value}', { value })
}

/** The part of a confidentiality, integrity and availability rating a note names. */
function ciaLeg(word: string, t: T): string {
  return t(`${K}cia.${word}`, word)
}

const sev = (m: RegExpExecArray, t: T) => ({ severity: severity(m[1], t) })

const RULES: Rule[] = [
  {
    re: /^Informational finding \u2014 no remediation required$/,
    key: 'informational',
    en: 'Informational finding, no fix required',
  },
  {
    re: /^In CISA KEV \(known exploited\) and reachable \(from (\d+) entry points\)$/,
    key: 'kevReachable',
    en: 'Known exploited (CISA KEV) and reachable from {count, plural, one {# entry point} other {# entry points}}',
    vars: (m) => ({ count: Number(m[1]) }),
  },
  {
    re: /^In CISA KEV \(known exploited\) on crown jewel asset$/,
    key: 'kevCrownJewel',
    en: 'Known exploited (CISA KEV) on a crown jewel asset',
  },
  {
    re: /^In CISA KEV \(known exploited\); reachability unknown$/,
    key: 'kevReachabilityUnknown',
    en: 'Known exploited (CISA KEV); reachability unknown',
  },
  {
    re: new RegExp(`^${EPSS}, reachable$`),
    key: 'epssReachable',
    en: '{epss}, reachable',
    vars: (m, t) => ({ epss: epss(m, t) }),
  },
  {
    re: new RegExp(`^${EPSS}, reachable, ${WORD} asset$`),
    key: 'epssReachableAsset',
    en: '{epss}, reachable, {criticality} asset',
    vars: (m, t) => ({ epss: epss(m, t), criticality: criticality(m[3], t) }),
  },
  {
    re: new RegExp(`^${EPSS}; reachability unknown$`),
    key: 'epssReachabilityUnknown',
    en: '{epss}; reachability unknown',
    vars: (m, t) => ({ epss: epss(m, t) }),
  },
  {
    re: new RegExp(`^${EPSS} on a ${WORD} asset; reachability unknown$`),
    key: 'epssAssetReachabilityUnknown',
    en: '{epss} on a {criticality} asset; reachability unknown',
    vars: (m, t) => ({ epss: epss(m, t), criticality: criticality(m[3], t) }),
  },
  {
    re: new RegExp(`^${WORD} severity, reachable$`, 'i'),
    key: 'severityReachable',
    en: '{severity} severity, reachable',
    vars: sev,
  },
  {
    re: new RegExp(`^${WORD} severity but not reachable from attacker perspective$`),
    key: 'severityNotReachable',
    en: '{severity} severity, but not reachable by an attacker',
    vars: sev,
  },
  {
    re: new RegExp(
      `^${WORD} severity; reachability unknown \\(no exposure or attack-path data for this asset\\)$`
    ),
    key: 'severityReachabilityNoData',
    en: '{severity} severity; reachability unknown (no exposure or attack path data for this asset)',
    vars: sev,
  },
  {
    re: new RegExp(`^${WORD} severity; reachability unknown$`),
    key: 'severityReachabilityUnknown',
    en: '{severity} severity; reachability unknown',
    vars: sev,
  },
  {
    re: new RegExp(
      `^${WORD} severity; reachable on internal networks only, not from the internet$`
    ),
    key: 'severityInternalOnly',
    en: '{severity} severity; reachable on internal networks only, not from the internet',
    vars: sev,
  },
  {
    re: new RegExp(`^${WORD} severity \u2014 track and fix opportunistically$`),
    key: 'severityOpportunistic',
    en: '{severity} severity; fix when convenient',
    vars: sev,
  },
  { re: /^Low likelihood\/impact$/, key: 'lowLikelihood', en: 'Low likelihood and impact' },
  {
    re: /^Reachable on internal networks only, not from the internet$/,
    key: 'internalOnly',
    en: 'Reachable on internal networks only, not from the internet',
  },
  {
    re: /^Not reachable from attacker perspective$/,
    key: 'notReachable',
    en: 'Not reachable by an attacker',
  },
  {
    re: /^capped at P2 until ownership is confirmed \(was (P\d); asset attribution: (.+)\)$/,
    key: 'attributionCap',
    en: 'Held at P2 until the asset is confirmed as yours (was {was})',
    vars: (m) => ({ was: m[1] }),
  },
  {
    re: /^Version-based match below 80% confidence and not known exploited: capped at P2 until a scan or validation confirms it$/,
    key: 'versionMatchCap',
    en: 'Matched by version only, not confirmed yet: held at P2 until a scan confirms it',
  },
  {
    re: /^Version-based match on a host the provider's shared front end serves: attributed to the provider, shown as context$/,
    key: 'sharedHosting',
    en: "Matched by version on the hosting provider's shared server: the provider's to fix",
  },
  {
    re: /^the asset was reached from the internet$/,
    key: 'reachedFromInternet',
    en: 'The asset was reached from the internet',
  },
  {
    re: new RegExp(`^criticality raised to ${WORD} by business unit '(.+)'$`),
    key: 'raisedByUnit',
    en: 'Criticality raised to {criticality} by the business unit {name}',
    vars: (m, t) => ({ criticality: criticality(m[1], t), name: m[2] }),
  },
  {
    re: new RegExp(`^criticality raised to ${WORD} by business service '(.+)'$`),
    key: 'raisedByService',
    en: 'Criticality raised to {criticality} by the business service {name}',
    vars: (m, t) => ({ criticality: criticality(m[1], t), name: m[2] }),
  },
  {
    re: new RegExp(`^criticality raised to ${WORD}: control plane of '(.+)'$`),
    key: 'raisedByControlPlane',
    en: 'Criticality raised to {criticality}: it controls {name}',
    vars: (m, t) => ({ criticality: criticality(m[1], t), name: m[2] }),
  },
  {
    re: /^floor applied: raised to P1 from (P\d), in CISA KEV \(known exploited\)$/,
    key: 'floorKev',
    en: 'Raised from {from} to P1: known exploited (CISA KEV)',
    vars: (m) => ({ from: m[1] }),
  },
  {
    re: /^floor applied: raised to P1 from (P\d), in CISA KEV and reproduced by validation$/,
    key: 'floorKevValidated',
    en: 'Raised from {from} to P1: known exploited (CISA KEV) and reproduced by validation',
    vars: (m) => ({ from: m[1] }),
  },
  {
    re: /^floor applied: raised to P1 from (P\d), exploited in the wild \((.+)\) and reproduced by validation$/,
    key: 'floorWildValidated',
    en: 'Raised from {from} to P1: exploited in the wild ({source}) and reproduced by validation',
    vars: (m) => ({ from: m[1], source: m[2] }),
  },
  {
    re: /^floor applied: raised to P1 from (P\d), reproduced by validation \(proven exploitable\)$/,
    key: 'floorValidated',
    en: 'Raised from {from} to P1: reproduced by validation, so it can be exploited',
    vars: (m) => ({ from: m[1] }),
  },
  {
    re: /^floor applied: raised to P1 from (P\d), exploited in the wild \((.+)\)$/,
    key: 'floorWild',
    en: 'Raised from {from} to P1: exploited in the wild ({source})',
    vars: (m) => ({ from: m[1], source: m[2] }),
  },
  {
    re: /^Exploited in the wild \((.+)\) and reachable \(from (\d+) entry points\)$/,
    key: 'wildReachable',
    en: 'Exploited in the wild ({source}) and reachable from {count, plural, one {# entry point} other {# entry points}}',
    vars: (m) => ({ source: m[1], count: Number(m[2]) }),
  },
  {
    re: /^Exploited in the wild \((.+)\) on crown jewel asset$/,
    key: 'wildCrownJewel',
    en: 'Exploited in the wild ({source}) on a crown jewel asset',
    vars: (m) => ({ source: m[1] }),
  },
  {
    re: /^Exploited in the wild \((.+)\); reachability unknown$/,
    key: 'wildReachabilityUnknown',
    en: 'Exploited in the wild ({source}); reachability unknown',
    vars: (m) => ({ source: m[1] }),
  },
  {
    re: /^raised to (P\d): public proof-of-concept exploit \((.+)\)$/,
    key: 'publicExploit',
    en: 'Raised to {to}: a public proof-of-concept exploit exists ({source})',
    vars: (m) => ({ to: m[1], source: m[2] }),
  },
  {
    re: /^raised to P2: no assigned owner \(unowned findings cannot be safely deprioritized\)$/,
    key: 'noOwner',
    en: 'Raised to P2: the asset has no owner',
  },
  {
    re: /^raised to (P\d) for business impact \(sensitive-data exposure\)$/,
    key: 'impactData',
    en: 'Raised to {to}: sensitive data is exposed',
    vars: (m) => ({ to: m[1] }),
  },
  {
    re: /^raised to (P\d) for business impact \(compliance impact\)$/,
    key: 'impactCompliance',
    en: 'Raised to {to}: it affects compliance',
    vars: (m) => ({ to: m[1] }),
  },
  {
    re: /^raised to (P\d) for business impact \(high CIA impact: ([a-z]+)=([a-z]+)\)$/,
    key: 'impactCia',
    en: 'Raised to {to}: the asset has a high {leg} rating',
    vars: (m, t) => ({ to: m[1], leg: ciaLeg(m[2], t) }),
  },
  {
    re: /^impact raised by CIA rating: ([a-z]+)=([a-z]+)$/,
    key: 'ciaNote',
    en: "Impact raised by the asset's {leg} rating ({level})",
    vars: (m, t) => ({
      leg: ciaLeg(m[1], t),
      level: severity(m[2] === 'moderate' ? 'medium' : m[2], t),
    }),
  },
  {
    re: /^compensating control present, not applied: a known-exploited finding stays at P1 or above$/,
    key: 'controlNotApplied',
    en: 'A compensating control exists but does not lower a known exploited finding below P1',
  },
  {
    re: /^The asset has a compensating control\. It does not change the priority\.$/,
    key: 'controlNotCounted',
    en: 'The asset has a compensating control. It does not change the priority.',
  },
  {
    re: /^lowered one level to (P\d) \(was (P\d)\): compensating control, (\d+)% reduction$/,
    key: 'controlLowered',
    en: 'Lowered from {from} to {to}: a compensating control reduces the risk by {pct}%',
    vars: (m) => ({ to: m[1], from: m[2], pct: m[3] }),
  },
  {
    re: /^Compliance check: priority from the benchmark level and the asset, never the scanner's severity$/,
    key: 'compliance',
    en: 'Compliance check: the priority comes from the benchmark level and the asset',
  },
  {
    re: /^Rule: (.+)$/,
    key: 'rule',
    en: 'Priority rule: {name}',
    vars: (m) => ({ name: m[1] }),
  },
]

/** Where a raised criticality came from, read from the reason the API wrote. */
export interface PrioritySource {
  kind: 'unit' | 'service'
  name: string
}

const SOURCE_RE = /^criticality raised to [A-Za-z]+ by business (unit|service) '(.+)'$/

/**
 * The business unit or service that raised the finding's criticality, so the
 * page can link to it. The API names at most one (the most critical).
 */
export function prioritySources(reason: string | null | undefined): PrioritySource[] {
  if (!reason) return []
  return reason
    .split(' \u00b7 ')
    .map((p) => SOURCE_RE.exec(p.trim()))
    .filter((m): m is RegExpExecArray => m !== null)
    .map((m) => ({ kind: m[1] === 'unit' ? 'unit' : 'service', name: m[2] }))
}

/** The base sentences in which a crown jewel is what made the finding P0. */
const CROWN_JEWEL_RE =
  /^(?:In CISA KEV \(known exploited\)|Exploited in the wild \(.+\)) on crown jewel asset$/

/**
 * Whether the asset being a crown jewel decided the class. A finding on a crown
 * jewel that has its class for another reason (its severity, being reachable)
 * was not raised by it.
 */
export function raisedByCrownJewel(reason: string | null | undefined): boolean {
  return (reason ?? '').split(' \u00b7 ').some((p) => CROWN_JEWEL_RE.test(p.trim()))
}

/** One part of the reason, worded from the catalog when its shape is known. */
function part(text: string, t: T): string {
  for (const rule of RULES) {
    const m = rule.re.exec(text)
    if (m) return t(`${K}${rule.key}`, rule.en, rule.vars?.(m, t))
  }
  return text
}

/**
 * The reason as sentences (each part capitalised, ending with a full stop),
 * or an empty string when there is none.
 */
export function priorityReasonText(reason: string | null | undefined, t: T = enT): string {
  if (!reason?.trim()) return ''
  return reason
    .split(' \u00b7 ')
    .map((p) => p.trim())
    .filter(Boolean)
    .map((p) => {
      const s = part(p, t)
      const cap = s.charAt(0).toUpperCase() + s.slice(1)
      return /[.!?]$/.test(cap) ? cap : `${cap}.`
    })
    .join(' ')
}

/**
 * The first part of the reason, worded, without a full stop: what a list
 * shows in its Why column. Empty when there is none.
 */
export function priorityReasonFirst(reason: string | null | undefined, t: T = enT): string {
  const first = (reason ?? '')
    .split(' \u00b7 ')
    .map((p) => p.trim())
    .find(Boolean)
  if (!first) return ''
  const s = part(first, t).replace(/[.!?]+$/, '')
  return s.charAt(0).toUpperCase() + s.slice(1)
}
