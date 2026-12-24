/**
 * The organization a page states on its API requests.
 *
 * The browser's cookies are shared by every tab, so the organization a request
 * is authorized for (the access token's) can change between the moment a page
 * builds a request and the moment the web server reads the cookies. The page
 * therefore states, in `X-Page-Organization`, the organization it renders.
 * The web server compares it with the token it is about to use and answers
 * 409 `ORGANIZATION_MISMATCH`, without calling the API, when they differ
 * (src/lib/api/page-organization-check.ts).
 *
 * The header only ever refuses. It never selects an organization, is no proof
 * of access and is not forwarded to the API, which reads the organization from
 * the access token alone. A request without it is handled as before: a page
 * that renders no organization (the account space), and a page loaded before
 * this existed.
 *
 * `installPageOrganizationFetch` (src/instrumentation-client.ts) adds it to
 * every same-origin API call of `window.fetch`; the two XMLHttpRequest uploads
 * add `pageOrganizationHeaders()` themselves. Navigations (`window.open`) and
 * the WebSocket cannot carry a header. Rule: web/docs/organization-switch.md.
 */

export const PAGE_ORGANIZATION_HEADER = 'X-Page-Organization'
export const ORGANIZATION_MISMATCH_CODE = 'ORGANIZATION_MISMATCH'

let pageOrganizationId: string | null = null

/** Set by the organization epoch (`setActiveTenantId`), never from a cookie read at send time. */
export function setPageOrganizationId(id: string | null): void {
  pageOrganizationId = id
}

export function getPageOrganizationId(): string | null {
  return pageOrganizationId
}

/** `{ 'X-Page-Organization': <id> }`, or `{}` when the page renders no organization. */
export function pageOrganizationHeaders(): Record<string, string> {
  return pageOrganizationId ? { [PAGE_ORGANIZATION_HEADER]: pageOrganizationId } : {}
}

/** The proxy's routes and the renewal: the answers that depend on the organization. */
function statesOrganization(input: RequestInfo | URL, origin: string): boolean {
  try {
    const raw = input instanceof Request ? input.url : input
    const url = new URL(raw, origin)
    return (
      url.origin === origin &&
      (url.pathname.startsWith('/api/v1/') || url.pathname === '/api/auth/refresh')
    )
  } catch {
    return false
  }
}

/** The `init` that carries the header, or the original when none is needed. */
export function withPageOrganization(
  input: RequestInfo | URL,
  init: RequestInit | undefined,
  origin: string
): RequestInit | undefined {
  if (!pageOrganizationId || !statesOrganization(input, origin)) return init
  const headers = new Headers(
    init?.headers ?? (input instanceof Request ? input.headers : undefined)
  )
  headers.set(PAGE_ORGANIZATION_HEADER, pageOrganizationId)
  return { ...init, headers }
}

const INSTALLED = Symbol.for('openctem.pageOrganizationFetch')

/** Wraps `win.fetch` once so API calls state the organization of the page. */
export function installPageOrganizationFetch(win: Window & typeof globalThis = window): void {
  const current = win.fetch as typeof fetch & { [INSTALLED]?: true }
  if (current[INSTALLED]) return
  const original = current.bind(win)
  const wrapped = ((input: RequestInfo | URL, init?: RequestInit) =>
    original(input, withPageOrganization(input, init, win.location.origin))) as typeof fetch & {
    [INSTALLED]?: true
  }
  wrapped[INSTALLED] = true
  win.fetch = wrapped
}
