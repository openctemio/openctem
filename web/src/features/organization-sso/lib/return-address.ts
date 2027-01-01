import type { ReplyProvider } from './parse-reply'

/** What can be shown of the return address, from the three places that must agree. */
export type ReturnAddress =
  | { kind: 'ok'; address: string }
  /** The server has no public address, or the web would send another one. */
  | { kind: 'missing' }
  | { kind: 'not_https' }
  /** Google takes no IP address and no name without a dot. */
  | { kind: 'google_host' }
  /** The page is open at another origin than the one sign-in returns to. */
  | { kind: 'other_origin'; address: string; origin: string; host: string; here: string }

export function checkReturnAddress(input: {
  provider: ReplyProvider
  /** The server's return address. */
  server: string
  /** The address the web sends to the provider. */
  web: string
  /** The origin the page is open at. */
  here: string
}): ReturnAddress {
  const { provider, server: address, web, here } = input
  if (!address || address !== web || !URL.canParse(address)) return { kind: 'missing' }
  const url = new URL(address)
  if (url.protocol !== 'https:' && url.hostname !== 'localhost') return { kind: 'not_https' }
  if (provider === 'google_workspace') {
    const ip = url.hostname.startsWith('[') || /^\d+(\.\d+){3}$/.test(url.hostname)
    if (ip || !url.hostname.includes('.')) return { kind: 'google_host' }
  }
  if (here !== url.origin) {
    return {
      kind: 'other_origin',
      address,
      origin: url.origin,
      host: url.host,
      here: URL.canParse(here) ? new URL(here).host : here,
    }
  }
  return { kind: 'ok', address }
}
