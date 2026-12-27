import type { useTranslation } from '@/context/i18n-provider'
import { formatNumber } from '@/lib/app-locale'

type T = ReturnType<typeof useTranslation>['t']

/**
 * Lists leave out what hangs off an out-of-scope asset unless the URL's
 * `out_of_scope` says otherwise (server/docs/architecture/out-of-scope.md).
 */
export const OUT_OF_SCOPE_PARAM = 'out_of_scope'

/** exclude (the default, never written to the URL), only, or include. */
export type OutOfScopeView = 'exclude' | 'only' | 'include'

export function outOfScopeView(search: string | URLSearchParams): OutOfScopeView {
  const q = typeof search === 'string' ? new URLSearchParams(search) : search
  const v = q.get(OUT_OF_SCOPE_PARAM)
  return v === 'only' || v === 'include' ? v : 'exclude'
}

/** `search` with the view set; the default leaves the param out. */
export function withOutOfScope(search: URLSearchParams, view: OutOfScopeView): URLSearchParams {
  const q = new URLSearchParams(search)
  q.delete(OUT_OF_SCOPE_PARAM)
  if (view !== 'exclude') q.set(OUT_OF_SCOPE_PARAM, view)
  return q
}

/** How many rows each reason hides (`out_of_scope_reasons` of a list with `out_of_scope=only`). */
export type OutOfScopeReasons = Record<string, number>

/** Why an asset is hidden, in the order the chip names them. */
const REASONS = [
  { kind: 'archived', key: 'archived', label: 'Archived', part: '{count} archived' },
  { kind: 'retired', key: 'retired', label: 'Retired', part: '{count} retired' },
  { kind: 'not_ours', key: 'notOurs', label: 'Not ours', part: '{count} not ours' },
] as const

/** The reason on a hidden row; undefined for none, or one this console does not know. */
export function outOfScopeReasonLabel(t: T, kind: string | undefined) {
  const r = REASONS.find((x) => x.kind === kind)
  return r && t(`common.outOfScope.reason.${r.key}`, r.label)
}

/** What a person had decided about an asset that a source reports again. */
export function seenAgainReason(kind: string | undefined): 'archived' | 'retired' | undefined {
  if (kind === 'archived_seen') return 'archived'
  return kind === 'retired_seen' ? 'retired' : undefined
}

/**
 * "104 not scanned, 15 archived"; undefined unless the reasons account for all
 * `total` hidden rows, so the split never shows less than the count.
 */
export function outOfScopeSplit(
  t: T,
  reasons: OutOfScopeReasons | undefined,
  total: number
): string | undefined {
  const parts = REASONS.filter((r) => (reasons?.[r.kind] ?? 0) > 0)
  if (!reasons || parts.reduce((n, r) => n + reasons[r.kind], 0) < total) return undefined
  return parts
    .map((r) =>
      t(`common.outOfScope.split.${r.key}`, r.part, { count: formatNumber(reasons[r.kind]) })
    )
    .join(', ')
}
