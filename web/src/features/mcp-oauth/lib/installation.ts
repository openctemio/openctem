import type { McpStatus } from '../api/connections'

/** What the connect page says about the address applications must use. */
export interface Installation {
  /** The public origin of this installation; empty when the server has none. */
  address: string
  /** The MCP endpoint every command holds. */
  endpoint: string
  /** The page where a terminal's code is entered. */
  deviceUrl: string
  /** The page was opened at another address: that one. */
  openedAs?: string
  /**
   * Why an application that calls from the internet cannot reach the address;
   * absent where the address alone does not tell.
   */
  unreachable?: 'internal' | 'port'
  /** Applications can sign in here. */
  signIn: boolean
  /** SHA-256 (hex) of the installation's own certificate authorities. */
  privateCA: string[]
}

/**
 * Reads the status of the server. An older server sends no address: then the
 * page goes by the address it was opened at, as before.
 */
export function describeInstallation(
  status: Partial<McpStatus> | undefined,
  pageOrigin: string
): Installation {
  const signIn = status?.sign_in !== 'no_https_address'
  const address = status?.address || (signIn ? pageOrigin : '')
  let unreachable: Installation['unreachable']
  if (status?.address_internal) unreachable = 'internal'
  else if (status?.address && hasOtherPort(status.address)) unreachable = 'port'
  return {
    address,
    // Without a public address a key still works at the address of the page.
    endpoint: `${address || pageOrigin}/api/v1/mcp`,
    deviceUrl: `${address}/oauth/device`,
    openedAs: address && pageOrigin && address !== pageOrigin ? pageOrigin : undefined,
    unreachable,
    signIn,
    privateCA: status?.private_ca ?? [],
  }
}

/** The address names a port, and it is not the one of https. */
function hasOtherPort(address: string): boolean {
  try {
    return new URL(address).port !== ''
  } catch {
    return false
  }
}

/** A SHA-256 in groups of four, as people compare it. */
export function fingerprintGroups(hex: string): string {
  return (hex.toUpperCase().match(/.{1,4}/g) ?? []).join(' ')
}

/** The name the browser gives the downloaded certificate. */
export const CERTIFICATE_FILE = 'openctem-platform-ca.pem'
