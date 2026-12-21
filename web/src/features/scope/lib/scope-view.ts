/**
 * The Scope page's four views: In scope (entries), Out of
 * scope (exclusions), Not decided (found assets in neither list, and the
 * shared provider addresses to settle) and Waiting (changes for a second
 * person). The view lives in `?view=`; older links used `?tab=` with the
 * list's former names, and still open the right view.
 */

export const SCOPE_VIEWS = ['in', 'out', 'undecided', 'waiting'] as const
export type ScopeView = (typeof SCOPE_VIEWS)[number]

const ALIASES: Record<string, ScopeView> = {
  in: 'in',
  entries: 'in',
  targets: 'in',
  out: 'out',
  exclusions: 'out',
  undecided: 'undecided',
  waiting: 'waiting',
  approvals: 'waiting',
}

/** The view a `?view=` (or an older `?tab=`) value names; anything else is In scope. */
export function parseScopeView(value: string | null | undefined): ScopeView {
  return value && Object.hasOwn(ALIASES, value) ? ALIASES[value] : 'in'
}

/** A link to one view of the Scope page, with its search and filters. */
export function scopeViewHref(
  view: ScopeView,
  params: Record<string, string | undefined> = {}
): string {
  const p = new URLSearchParams()
  if (view !== 'in') p.set('view', view)
  for (const [k, v] of Object.entries(params)) if (v) p.set(k, v)
  const qs = p.toString()
  return qs ? `/scope?${qs}` : '/scope'
}
