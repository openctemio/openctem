/**
 * An exclusion that leaves a target out without naming it: a run, the scan
 * preview and the asset page say why in the same words.
 */

/** Scoping > Out of scope. */
export const OUT_OF_SCOPE_HREF = '/scope?view=out'

export interface ExclusionRuleRef {
  kind?: string
  /** `id`, `pattern` and `known_as` are absent when the reader may not see the exclusion or the asset. */
  id?: string
  pattern?: string
  /** The path of the target, a URL, cannot be read. */
  path_unreadable?: boolean
  /** The target is an address, and this excluded name resolves to it. */
  resolved_name?: string
  resolved_at?: string
  /** The rule holds another name of the asset: `known_as`. */
  other_name?: 'former' | 'merged' | 'recorded'
  known_as?: string
  /** The rule covers another site of the host, and the tool cannot be kept out of it. */
  other_site?: boolean
}

type T = (key: string, fallback?: string, vars?: Record<string, string | number>) => string

/** Why the rule leaves the target out, or '' when the rule names the target itself. */
export function exclusionReason(t: T, rule: ExclusionRuleRef): string {
  if (rule.path_unreadable) return t('scans.excluded.unreadable')
  if (rule.other_site) return t('scans.excluded.otherSite')
  if (rule.other_name && rule.known_as && rule.pattern)
    return t(`scans.excluded.name.${rule.other_name}`, undefined, {
      name: rule.known_as,
      pattern: rule.pattern,
    })
  if (rule.other_name && rule.resolved_name) return t('scans.excluded.resolvedOtherName')
  if (rule.other_name) return t('scans.excluded.otherName')
  if (rule.resolved_name) return t('scans.excluded.resolved')
  return ''
}
