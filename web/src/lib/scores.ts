/**
 * Missing scores stay missing.
 *
 * A score, rank or percentile that the API did not send (null, undefined) or
 * that is a stored placeholder must never be shown as a number: "Critical (0)"
 * reads as CVSS 0 and "0th percentile (raises priority)" as a fact. Map every
 * nullable score through these helpers at the boundary (API mapper) so every
 * component downstream receives either a real number or undefined.
 */

type Maybe = number | null | undefined

function isNum(v: Maybe): v is number {
  return typeof v === 'number' && Number.isFinite(v)
}

/**
 * A CVSS base score worth showing: 0.1-10. A zero (or a missing value) means
 * "not scored" - CVSS 0.0 is the "None" rating and never belongs next to a
 * Critical, High, Medium or Low label.
 */
export function knownCvss(score: Maybe): number | undefined {
  return isNum(score) && score > 0 ? score : undefined
}

/**
 * An EPSS percentile (0-100 rank) worth showing. A missing rank stays
 * undefined. A rank under 1 next to an EPSS probability of 1% or more cannot
 * be real (a 1% probability already ranks far above the bottom of the scale):
 * it is a stored placeholder or a 0-1 fraction, so it is treated as unknown
 * too instead of reading "0th percentile".
 */
export function knownEpssPercentile(percentile: Maybe, epssScore?: Maybe): number | undefined {
  if (!isNum(percentile)) return undefined
  if (percentile < 1 && isNum(epssScore) && epssScore >= 0.01) return undefined
  return percentile
}

/**
 * The EPSS pair (probability and rank) shown for a finding. The two always
 * come from the same record: the finding's own copy when it has a score,
 * otherwise the CVE record's. Mixing the finding's score with the CVE
 * record's rank pairs numbers from different days or sources.
 */
export function epssPair(
  own: { score: Maybe; percentile: Maybe },
  record?: { score: Maybe; percentile: Maybe }
): { score: number | undefined; percentile: number | undefined } {
  const src = isNum(own.score) || !record ? own : record
  const score = isNum(src.score) ? src.score : undefined
  return { score, percentile: knownEpssPercentile(src.percentile, src.score) }
}
