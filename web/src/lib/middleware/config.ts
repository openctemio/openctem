/**
 * Route classes for the proxy (src/proxy.ts).
 *
 * Every page route requires a tenant session unless it is listed here. A
 * prefix matches on a path-segment boundary: `/login` covers `/login` and
 * `/login/x`, not `/loginx`.
 */

/** Pages that open without any session. */
export const PUBLIC_ROUTES = [
  '/login',
  '/register',
  '/forgot-password',
  '/reset-password',
  // One-time setup link for an account an administrator created (the user has
  // no session yet). Same token mechanism as /reset-password.
  '/set-password',
  // Invitation preview: an invited person without an account must be able to
  // see it and choose "Sign in" or "Create your account". The page only calls
  // the public preview endpoint until they act.
  '/invitations',
  '/verify-email',
  // Where a refused sign-up lands (no session): the same page for everyone.
  '/not-set-up',
  // Before a sign-in page an organization entered: the person has no session yet.
  '/leave',
  // Request access when sign-up is closed, and its emailed confirmation link.
  '/request-access',
  // OAuth / SSO provider callbacks: the session cookie is set by these pages.
  '/auth/callback',
  '/auth/sso/callback',
  // After a sign-in: decides the landing from the memberships (it sends a
  // visitor without a session to /login itself).
  '/auth/continue',
  // Metadata routes (app/icon.tsx, app/apple-icon.tsx, app/opengraph-image.tsx):
  // the sign-in page's favicon and a shared link's preview image must load
  // without a session. They render the instance brand only.
  '/icon',
  '/apple-icon',
  '/opengraph-image',
  // The legal documents (built-in templates when LEGAL_PAGES_ENABLED=true,
  // 404 otherwise): linked from the sign-in page and from each other.
  '/terms',
  '/acceptable-use',
  '/privacy',
  '/dpa',
  '/subprocessors',
  // The page a promotion to platform administrator e-mail links to: it keeps
  // the token from the fragment across the trip to sign in, and answers only
  // with the signed-in account the request names.
  '/admin-promotion',
] as const

export type PublicRoute = (typeof PUBLIC_ROUTES)[number]

/** `path` is `prefix` or below it (segment boundary). */
export function underPrefix(path: string, prefix: string): boolean {
  return path === prefix || path.startsWith(`${prefix}/`)
}

/** A page that opens without a session. */
export function isPublicRoute(pathname: string): boolean {
  return PUBLIC_ROUTES.some((route) => underPrefix(pathname, route))
}

/**
 * The account area (`app/(account)`): pages about the person, served by the
 * account routes only. Every signed-in session may open them, with or without
 * an organization, so a person whom an organization does not admit yet (its
 * two-factor or single sign-on rule) still reaches their own settings. A session
 * without an organization (account-only) may open nothing else: other pages
 * redirect to ACCOUNT_HOME_PATH. The API enforces the same boundary with its own
 * allow-list of routes; this list only keeps the person off pages that would
 * show errors. Exact paths.
 */
export const ACCOUNT_ONLY_PAGES = [
  '/account',
  '/account/security',
  '/account/preferences',
  // The second-factor step an organization asks for before it admits the
  // session: a member without it holds only an account session.
  '/two-factor-setup',
  '/account/organizations',
  // The page the ownership-invitation email links to. The person it is sent to
  // has no organization yet (the invitation creates the first owner of one),
  // so it must open for an account-only session; the API's tenant-less
  // allow-list carries its three routes. Not an account page (no navigation
  // item).
  '/ownership-invitations',
] as const

/** Where an account-only session lands: its organizations and invitations. */
export const ACCOUNT_HOME_PATH = '/account/organizations'

/**
 * Pages a signed-in person opens before an organization is selected (besides
 * ACCOUNT_ONLY_PAGES): the organization picker, organization creation, the
 * ownership invitation and the sign-in consent pages. Every other page works
 * inside an organization: a session that has none selected goes to
 * CONTINUE_PATH first, which picks it from the memberships.
 */
export const NO_ORGANIZATION_PAGES = [
  '/select-tenant',
  '/onboarding',
  // Also in ACCOUNT_ONLY_PAGES (exact path); here it keeps sub-paths open.
  '/ownership-invitations',
  '/oauth',
  '/mcp',
] as const

/** Decides the landing of a session that has no organization selected. */
export const CONTINUE_PATH = '/auth/continue'

/** The tenant app's sign-in page. */
export const LOGIN_PATH = '/login'

/** API routes (the /api/v1 BFF, /api/auth/*, /api/health) handle their own auth. */
export const API_PREFIX = '/api'

/**
 * The query parameter that carries the page to return to after sign-in. The
 * /login page also accepts the older `redirect` and `returnTo`.
 */
export const NEXT_PARAM = 'next'
