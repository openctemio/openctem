/**
 * Whether the server takes a return address (redirect URI), said while the
 * person types. The rule is ValidateRedirectURI of the server
 * (pkg/domain/mcpoauth/redirect.go): https on any host, or http on this
 * computer only, no fragment and no user name. Both sides run the same table of
 * cases; the server still decides.
 */

export type ReturnAddressProblem = 'format' | 'extra' | 'http' | 'scheme'

/** The most return addresses one application may have. */
export const MAX_RETURN_ADDRESSES = 20

const MAX_LENGTH = 2048
const PARTS = /^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)([^?#]*)/i
const HOST_PORT = /^(\[[0-9a-f:.]+\]|[^\s:[\]"<>\\^`{|}%]+)(?::\d*)?$/i

function isThisComputer(host: string): boolean {
  if (host.toLowerCase() === 'localhost') return true
  if (host.startsWith('[')) {
    try {
      // The canonical spelling of every way to write the loopback address.
      const h = new URL(`http://${host}/`).hostname
      return h === '[::1]' || /^\[::ffff:7f[0-9a-f]{2}:[0-9a-f]{1,4}\]$/.test(h)
    } catch {
      return false
    }
  }
  const parts = host.split('.')
  return (
    parts.length === 4 &&
    parts[0] === '127' &&
    parts.every((p) => /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255)
  )
}

/** Why the server would refuse the address; null when it takes it. */
export function returnAddressProblem(raw: string): ReturnAddressProblem | null {
  if (!raw || new TextEncoder().encode(raw).length > MAX_LENGTH) return 'format'
  const m = PARTS.exec(raw)
  if (!m || !m[2]) return 'format'
  const [, scheme, authority, path] = m
  if (raw.includes('#') || authority.includes('@')) return 'extra'
  const host = HOST_PORT.exec(authority)?.[1]
  if (!host || /%(?![0-9a-f]{2})/i.test(path)) return 'format'
  switch (scheme.toLowerCase()) {
    case 'https':
      return null
    case 'http':
      return isThisComputer(host) ? null : 'http'
    default:
      return 'scheme'
  }
}

/** The first address the server would refuse, with the reason. */
export function firstBadAddress(
  addresses: string[]
): { address: string; problem: ReturnAddressProblem } | null {
  for (const address of addresses) {
    const problem = returnAddressProblem(address)
    if (problem) return { address, problem }
  }
  return null
}

/**
 * The addresses of an application on a computer. Both spellings: the server
 * compares them letter by letter, only the port may differ.
 */
export function computerAddresses(port: number): string[] {
  return [`http://127.0.0.1:${port}/callback`, `http://localhost:${port}/callback`]
}
