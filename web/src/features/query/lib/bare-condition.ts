import { queryApi, type ParseResult, type QueryEntity } from '../api/query-api'

/**
 * A condition of the long form typed without its "<entity> where":
 * `severity in (critical, high)`, `status not in (new)`, `cvss_score between
 * 7 and 10`, `assignee is empty`. The search box reads these words as a text
 * search (the short form writes `severity=critical,high`), which matches
 * nothing and says nothing.
 */
const BARE_CONDITION = /^\s*[A-Za-z_][\w.]*\s+(?:not\s+in|in|between|is)\b/i

/** Problems that mean "these words are not a condition": the text search stands. */
const NOT_A_CONDITION = new Set(['syntax', 'unknown_field', 'wrong_entity', 'pipeline_not_allowed'])

/**
 * The reading of a box text a person meant: when the server read the text as
 * words only and it is shaped like a long-form condition, the same text is
 * checked once more as `<entity> where <text>`.
 * - It is a valid condition: that reading is returned, as a short-form result
 *   whose `query` is the long form (what a caller stores or runs).
 * - Its field is real but a value or operator is not: the problems are
 *   returned on the typed text (positions moved back), so the box says what
 *   to fix instead of searching for the words.
 * - Anything else: the first reading stands (it was a text search).
 * At most one more request, and only for a text of that shape.
 */
export async function readBareCondition(
  entity: QueryEntity,
  text: string,
  first: ParseResult
): Promise<ParseResult> {
  if (!first.valid || first.form === 'long' || !BARE_CONDITION.test(text)) return first
  if (first.chips.length === 0 || first.chips.some((c) => c.kind !== 'text')) return first
  const prefix = `${entity} where `
  let long: ParseResult
  try {
    long = await queryApi.parse({ entity, text: prefix + text })
  } catch {
    return first
  }
  if (long.valid) {
    return { ...long, form: 'short', query: long.query || prefix + text.trim() }
  }
  if (long.problems.length === 0 || long.problems.some((p) => NOT_A_CONDITION.has(p.code))) {
    return first
  }
  return {
    ...long,
    form: 'short',
    problems: long.problems.map((p) => ({
      ...p,
      start: Math.max(0, p.start - prefix.length),
      end: Math.max(0, p.end - prefix.length),
    })),
  }
}
