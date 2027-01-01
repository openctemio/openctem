/**
 * Console pages that changed address. The old one answers a permanent redirect
 * (next.config.ts) and an extension may not put a page on it. Targets are
 * constants, never taken from the request; Next keeps the query string.
 * Plain data with no import: next.config.ts reads it too.
 */
export const MOVED_CONSOLE_ADDRESSES: Readonly<Record<string, string>> = {
  '/system/threat-intel': '/system/vulnerability-data',
}
