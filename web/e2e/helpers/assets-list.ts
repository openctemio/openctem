/**
 * The assets page's list request: the one whose rows carry the triage facts
 * the table shows (`with_triage`). The page also sends one-row requests to the
 * same path that only count something; they can answer first, with no rows.
 */
export function isAssetsList(url: string | URL): boolean {
  const u = new URL(url)
  return u.pathname === '/api/v1/assets' && u.searchParams.get('with_triage') === 'true'
}
