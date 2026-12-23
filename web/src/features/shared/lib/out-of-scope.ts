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
