/**
 * Is a typed asset name a name of its type? The form's own check, so the
 * field says what is wrong before anything is sent. It mirrors the API's
 * check (server pkg/domain/asset/typed_name.go), which stays the authority:
 * where the two could differ this one is the more lenient, and the form also
 * shows the API's refusal on the field (nameProblemFromError).
 *
 * A domain is a host name, an IP address an address, a website, an HTTP
 * service and a discovered URL a web address, an open port host:port, and a
 * network written as a range a real range. Other types take free text.
 */
import { ApiClientError } from '@/lib/api/error-handler'
import { ASSET_TYPE_ALIASES } from '@/features/asset-types/registry.generated'

export const NAME_PROBLEMS = [
  'not_a_host_name',
  'not_an_ip_address',
  'not_a_url',
  'not_a_port',
  'not_a_cidr',
] as const
export type NameProblem = (typeof NAME_PROBLEMS)[number]

type Translate = (key: string, fallback?: string) => string

const FALLBACK: Record<NameProblem, string> = {
  not_a_host_name: 'Enter a host name such as example.com.',
  not_an_ip_address: 'Enter an IPv4 or IPv6 address such as 192.0.2.10.',
  not_a_url: 'Enter a web address such as https://app.example.com.',
  not_a_port: 'Enter a host and a port such as 192.0.2.10:443.',
  not_a_cidr: 'Enter an address range such as 192.0.2.0/24, or a plain name.',
}

/** The sentence shown under the name field for a problem. */
export function nameProblemText(t: Translate, problem: NameProblem): string {
  return t(`assets.form.nameProblem.${problem}`, FALLBACK[problem])
}

const LABEL = /^(?!-)[a-z0-9_-]{1,63}(?<!-)$/i
const SCHEME = /^(https?|ftp|ssh):\/\//i

function isIPv4(s: string): boolean {
  const parts = s.split('.')
  return parts.length === 4 && parts.every((p) => /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255)
}

function isIPv6(s: string): boolean {
  if (!s.includes(':') || !/^[0-9a-f:.]+$/i.test(s)) return false
  try {
    new URL(`http://[${s}]/`)
    return true
  } catch {
    return false
  }
}

function isIP(s: string): boolean {
  return isIPv4(s) || isIPv6(s)
}

/** Host labels, at least `min` of them; a name with other scripts is checked in its ASCII form. */
function hostLabels(host: string, min: number): boolean {
  let ascii = host
  if (/[^\x00-\x7f]/.test(host)) {
    try {
      ascii = new URL(`http://${host}/`).hostname
    } catch {
      return false
    }
  }
  if (!ascii || ascii.length > 253) return false
  const labels = ascii.split('.')
  return labels.length >= min && labels.every((l) => LABEL.test(l))
}

function hostOrAddress(host: string): boolean {
  const h = host.replace(/\.$/, '')
  return isIP(h) || hostLabels(h, 1)
}

function validPort(p: string): boolean {
  return /^\d{1,5}$/.test(p) && Number(p) >= 1 && Number(p) <= 65535
}

function isHostname(name: string): boolean {
  let host = name.replace(SCHEME, '')
  const port = host.match(/^([^:]+):[^:]*$/)
  if (port) host = port[1]
  const slash = host.indexOf('/')
  if (slash > 0) host = host.slice(0, slash)
  host = host.toLowerCase().replace(/\.$/, '')
  if (isIP(host)) return false
  if (host.startsWith('*.')) host = host.slice(2)
  return !host.includes('*') && hostLabels(host, 2)
}

function isAddress(name: string): boolean {
  let s = name.replace(SCHEME, '')
  if (s.startsWith('[')) {
    const m = s.match(/^\[([^\]]+)\](?::\d*)?$/)
    s = m ? m[1] : s.replace(/^\[|\]$/g, '')
  } else if ((s.match(/:/g) ?? []).length === 1) {
    s = s.slice(0, s.indexOf(':'))
  }
  s = s.replace(/\/(32|128)$/, '')
  const zone = s.indexOf('%')
  if (zone > 0) s = s.slice(0, zone)
  return isIP(s.trim())
}

function isWebAddress(name: string): boolean {
  let u: URL
  try {
    u = new URL(name.includes('://') ? name : `https://${name}`)
  } catch {
    return false
  }
  return /^https?:$/.test(u.protocol) && !u.username && !u.password && u.hostname !== ''
}

function isHostPort(name: string): boolean {
  let host: string
  let rest: string
  const bracketed = name.match(/^\[([^\]]+)\]:?(.*)$/)
  if (bracketed) {
    host = bracketed[1]
    rest = bracketed[2]
  } else {
    // Stored form of an IPv6 port ("2001:db8::1:22:tcp"): the last two parts.
    const stored = name.match(/^([0-9a-f:.]*:[0-9a-f:.]*):(\d+):([a-z]+)$/i)
    if (stored) return isIPv6(stored[1]) && validPort(stored[2]) && isProtocol(stored[3])
    const at = name.indexOf(':')
    if (at <= 0) return false
    host = name.slice(0, at)
    rest = name.slice(at + 1)
  }
  const [port, proto, ...more] = rest.split(/[:/]/)
  if (more.length > 0 || !validPort(port ?? '')) return false
  if (proto !== undefined && proto !== '' && !isProtocol(proto)) return false
  return hostOrAddress(host.replace(SCHEME, ''))
}

function isProtocol(p: string): boolean {
  return ['tcp', 'udp', 'sctp'].includes(p.toLowerCase())
}

function isRange(name: string): boolean {
  const [addr, bits, ...more] = name.split('/')
  if (more.length > 0 || !/^\d{1,3}$/.test(bits ?? '')) return false
  if (isIPv4(addr)) return Number(bits) <= 32
  return isIPv6(addr) && Number(bits) <= 128
}

function isCloudResourceId(name: string): boolean {
  const lower = name.toLowerCase()
  return (
    (lower.startsWith('arn:') && (name.match(/:/g) ?? []).length >= 5) ||
    (lower.startsWith('/subscriptions/') && lower.includes('/providers/')) ||
    (name.startsWith('//') && name.includes('.googleapis.com/')) ||
    /^projects\/[^/]+\/(zones|regions|locations|global)\//.test(name)
  )
}

/**
 * Why `name` is not a name of the type, or null when it is (or the type's
 * name is free text). `assetType` may be a core type or an alias.
 */
export function typedNameProblem(
  name: string,
  assetType: string | undefined,
  subType?: string
): NameProblem | null {
  const value = name.replace(/\0/g, '').replace(/\s+/g, ' ').trim()
  if (!value || !assetType) return null
  const alias = ASSET_TYPE_ALIASES[assetType]
  const type = alias?.type ?? assetType
  const sub = subType || alias?.subType || ''

  switch (type) {
    case 'domain':
    case 'subdomain':
      return isHostname(value) ? null : 'not_a_host_name'
    case 'ip_address':
      return isAddress(value) ? null : 'not_an_ip_address'
    case 'service':
      if (isCloudResourceId(value)) return null
      if (sub === 'http' || sub === 'discovered_url')
        return isWebAddress(value) ? null : 'not_a_url'
      if (sub === 'open_port') return isHostPort(value) ? null : 'not_a_port'
      return null
    case 'application':
      return sub === 'website' && !isWebAddress(value) ? 'not_a_url' : null
    case 'network': {
      const addr = value.split('/')[0]
      const asRange = value.includes('/') && addr !== '' && /^[0-9a-f.:]+$/i.test(addr)
      return asRange && !isRange(value) ? 'not_a_cidr' : null
    }
    default:
      return null
  }
}

/** The problem the API named when it refused the name (422, field "name"). */
export function nameProblemFromError(err: unknown): NameProblem | null {
  if (!(err instanceof ApiClientError)) return null
  const details: unknown = err.details
  const list: unknown[] = Array.isArray(details)
    ? details
    : Array.isArray((details as { errors?: unknown } | undefined)?.errors)
      ? (details as { errors: unknown[] }).errors
      : []
  for (const d of list) {
    const entry = d as { field?: unknown; reason?: unknown } | null
    if (entry?.field !== 'name') continue
    const hit = NAME_PROBLEMS.find((p) => p === entry.reason)
    if (hit) return hit
  }
  return null
}
