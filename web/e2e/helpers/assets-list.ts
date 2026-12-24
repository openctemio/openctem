/**
 * The assets page's list request, not the second one beside it that only
 * counts what the list leaves out (`out_of_scope=only`). That one can answer
 * first, with no rows, so a test that waits for the rows names the list.
 */
export function isAssetsList(url: string | URL): boolean {
  const u = new URL(url)
  return u.pathname === '/api/v1/assets' && u.searchParams.get('out_of_scope') !== 'only'
}
