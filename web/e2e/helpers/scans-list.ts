/**
 * The scans page's list request. The page also asks for the platform's own
 * scans (`origin=system`, a fixed number of rows) and that answer can come
 * first, with none: only the list carries the page it shows.
 */
export function isScansList(url: string | URL): boolean {
  const u = new URL(url)
  return u.pathname === '/api/v1/scans' && u.searchParams.has('page')
}
