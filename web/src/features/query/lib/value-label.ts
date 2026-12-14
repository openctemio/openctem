import type { QueryEntity } from '../api/query-api'

type Translate = (key: string, fallback?: string) => string

/**
 * Where the plain words of a choice field's values already live: the same
 * labels the lists and badges show, so the search box never invents a second
 * word for a status.
 */
const LABEL_KEYS: Record<string, string> = {
  'findings.status': 'findings.status.',
  'findings.state': 'vulnPage.list.state.',
  'findings.severity': 'severity.',
  'findings.asset_criticality': 'severity.',
}

/** translate() returns the fallback when nothing matches. */
function lookup(t: Translate, key: string): string | undefined {
  const found = t(key, '\u0000')
  return found === '\u0000' || found === key ? undefined : found
}

/** "not_reproduced" as "Not reproduced". */
function spelledOut(token: string): string {
  const words = token.replace(/[_-]+/g, ' ').trim()
  return words.charAt(0).toUpperCase() + words.slice(1)
}

/**
 * The plain words for a value token of a choice field, to show beside the
 * token in the suggestion list ("dispositioned" Dismissed, "in_progress" In
 * progress). Undefined when there is nothing to add: the token already reads
 * as its own label ("open"), or no label is known in the reader's language.
 */
export function valueLabel(
  t: Translate,
  locale: string,
  entity: QueryEntity,
  path: string,
  token: string
): string | undefined {
  if (!/^[A-Za-z0-9_-]+$/.test(token)) return undefined
  const prefix = LABEL_KEYS[`${entity}.${path}`]
  let label = prefix ? lookup(t, `${prefix}${token}`) : undefined
  // The tokens are English words: spelling one out helps an English reader only.
  if (!label && locale.startsWith('en') && /[_-]/.test(token)) label = spelledOut(token)
  if (!label || label.toLowerCase() === token.toLowerCase()) return undefined
  return label
}
