/**
 * Which asset types a scan started from the inventory can reach, and how.
 * One rule for the asset page, the row menu and the bulk bar. It is only a
 * hint for the menu: the server checks the asset, its scope and the caller
 * again on every scan.
 */

/** Types a quick scan names by the asset's own name (a host name or an address). */
export const QUICK_SCAN_TYPES: ReadonlySet<string> = new Set(['domain', 'subdomain', 'ip_address'])

/**
 * Other scannable types whose name is a network target (a URL, host and port,
 * host name or range): the New scan form takes them with the asset filled in.
 */
export const FORM_SCAN_TYPES: ReadonlySet<string> = new Set([
  'service',
  'http_service',
  'open_port',
  'discovered_url',
  'application',
  'website',
  'api',
  'host',
  'compute',
  'endpoint',
  'network',
  'container_registry',
])

/**
 * How a scan reaches an asset of this type:
 *  - quick: "Scan now", the quick scan with the asset's id.
 *  - form: "Scan...", the New scan form with the asset filled in.
 *  - repository: no network target; a repository is scanned through an asset group.
 *  - no_address: scannable by a tool, but its name is not a network address.
 */
export type ScanReach = 'quick' | 'form' | 'repository' | 'no_address'

export function scanReachFor(type: string): ScanReach {
  if (QUICK_SCAN_TYPES.has(type)) return 'quick'
  if (FORM_SCAN_TYPES.has(type)) return 'form'
  if (type === 'repository') return 'repository'
  return 'no_address'
}

/** The permissions a scan started from the inventory needs (the API checks again). */
export const SCAN_START_PERMISSIONS = ['scans:write', 'scans:execute'] as const
