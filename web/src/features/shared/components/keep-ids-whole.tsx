import * as React from 'react'

/**
 * Identifiers inside a title ("CVE-2023-34362", "GHSA-xxxx-xxxx-xxxx",
 * "CWE-79") break only around themselves, never at their own hyphens: a
 * browser may wrap after any hyphen, which drew "(CVE-2023-" on one line and
 * "34362)" on the next. The text and what is copied stay the same; only the
 * id is kept on one line.
 */
const ID_TOKEN = /(CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3}|CWE-\d+|CAPEC-\d+)/gi

export function keepIdsWhole(
  text: string,
  /** How the text around the ids is drawn (a title passes `breakLongWords`). */
  rest: (part: string) => React.ReactNode = (part) => part
): React.ReactNode {
  const parts = text.split(ID_TOKEN)
  if (parts.length === 1) return rest(text)
  return parts.map((part, i) =>
    i % 2 === 1 ? (
      <span key={i} data-slot="id-token" className="whitespace-nowrap">
        {part}
      </span>
    ) : (
      <React.Fragment key={i}>{rest(part)}</React.Fragment>
    )
  )
}
