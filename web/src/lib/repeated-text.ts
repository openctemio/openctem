/**
 * Owner rule: no text says the same thing twice. A heading and the line under
 * it often come from one source ("Access revoked" over "Access revoked. The
 * sensor can no longer connect."): the line then repeats its heading. These
 * helpers decide once, for every surface that draws a title over a body.
 */

/** Lower case, inner spaces folded, trailing punctuation dropped. */
function normalize(s: string): string {
  return s
    .trim()
    .replace(/\s+/g, ' ')
    .replace(/[\s.:;,!…-]+$/u, '')
    .toLocaleLowerCase()
}

/**
 * The body without the title it repeats:
 * - equal to the title (case and end punctuation aside): '' (say it once);
 * - starts with the title and a sentence break (". ", ": ", " - "): the rest,
 *   with its first letter upper case;
 * - otherwise the body as given.
 */
export function bodyAfterTitle(title: string, body: string): string {
  const t = normalize(title)
  if (!t) return body
  if (normalize(body) === t) return ''
  const trimmed = body.trimStart()
  if (trimmed.slice(0, t.length).toLocaleLowerCase() !== t) return body
  const rest = trimmed.slice(t.length)
  const m = /^\s*(?:[.:;!]|\s[-–—])\s+/u.exec(rest)
  if (!m) return body
  const after = rest.slice(m[0].length)
  if (!after) return ''
  return after.charAt(0).toLocaleUpperCase() + after.slice(1)
}

/**
 * True when a secondary line adds nothing to its primary line: it is equal
 * to it, or the primary already contains it ("Payments 2026 - final report"
 * over "Payments 2026"; a member whose name is their e-mail address).
 */
export function repeatsText(primary: string, secondary: string): boolean {
  const s = normalize(secondary)
  if (!s) return true
  return normalize(primary).includes(s)
}
