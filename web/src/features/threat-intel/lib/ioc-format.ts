/**
 * Whether an indicator value fits its type, in words a person can act on. The
 * server checks the same formats and stays the authority; this only says what
 * is wrong before a round trip. Returns the translation key of the problem, or
 * null when the value looks right (or the type has no fixed format).
 */
import type { IOCType } from '../api/use-iocs-api'

const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/
const IPV6 = /^[0-9a-f:.]+$/i
const DOMAIN =
  /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i
const FILE_HASH = /^([0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128})$/i

export function iocFormatProblem(type: IOCType, raw: string): string | null {
  const v = raw.trim()
  if (!v) return null
  switch (type) {
    case 'ip': {
      const m = IPV4.exec(v)
      if (m)
        return m.slice(1).every((o) => Number(o) <= 255) ? null : 'threatIntel.iocs.create.badIp'
      return v.includes(':') && IPV6.test(v) ? null : 'threatIntel.iocs.create.badIp'
    }
    case 'domain':
      return DOMAIN.test(v) ? null : 'threatIntel.iocs.create.badDomain'
    case 'url':
      try {
        const u = new URL(v)
        return u.host ? null : 'threatIntel.iocs.create.badUrl'
      } catch {
        return 'threatIntel.iocs.create.badUrl'
      }
    case 'file_hash':
      return FILE_HASH.test(v) ? null : 'threatIntel.iocs.create.badHash'
    default:
      return null
  }
}
