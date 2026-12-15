import { queryApi, type ParseResult, type QueryEntity } from '../api/query-api'

/**
 * A condition of the long form typed without its "<entity> where":
 * `severity in (critical, high)`, `status not in (new)`, `cvss_score between
 * 7 and 10`, `assignee is empty`, anywhere in the text, so also the second
 * condition of `status = new and severity in (high)`. The search box reads
 * these words as a text search (the short form writes
 * `severity=critical,high`), which matches nothing and says nothing.
 */
const LONG_FORM_CONDITION = /(?:^|[\s(])[A-Za-z_][\w.]*\s+(?:not\s+in|in|between|is)\b/i

/**
 * Conditions joined with "and" or "or" (`severity in (high) and status =
 * new`): only the long form joins conditions with words, so such a text is
 * offered to the query parser as a whole expression. The parser decides; no
 * grammar is repeated here.
 */
const JOINED = /\S\s+(?:and|or)\s+\S/i

/** Problems that mean "these words are not a condition": the text search stands. */
const NOT_A_CONDITION = new Set(['syntax', 'unknown_field', 'wrong_entity', 'pipeline_not_allowed'])

/**
 * The reading of a box text a person meant: when the server read some of the
 * text as words and it holds a long-form condition or conditions joined with
 * and/or, the whole text is checked once more as `<entity> where <text>`.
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
  if (!first.valid || first.form === 'long') return first
  if (!LONG_FORM_CONDITION.test(text) && !JOINED.test(text)) return first
  // Something was read as words: a reading made only of conditions stands.
  if (!first.chips.some((c) => c.kind === 'text')) return first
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
