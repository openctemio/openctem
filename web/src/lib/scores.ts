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
 * undefined. A rank of exactly 0 next to an EPSS probability of 1% or more is
 * a stored placeholder (the real rank of such a score is far above the
 * bottom), so it is treated as unknown too.
 */
export function knownEpssPercentile(percentile: Maybe, epssScore?: Maybe): number | undefined {
  if (!isNum(percentile)) return undefined
  if (percentile === 0 && isNum(epssScore) && epssScore >= 0.01) return undefined
  return percentile
}
