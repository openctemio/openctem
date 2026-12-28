/**
 * The findings page's list request, not the two beside it that only count:
 * what the list leaves out (`out_of_scope=only`) and the practices. The first
 * can answer before the list, with no rows, so a test that waits for the rows
 * names the list.
 */
export function isFindingsList(url: string | URL): boolean {
  const u = new URL(url)
  if (u.searchParams.get('include') === 'practice_counts') return false
  return u.pathname === '/api/v1/findings' && u.searchParams.get('out_of_scope') !== 'only'
}
