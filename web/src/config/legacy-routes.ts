/**
 * Every renamed or retired UI route, served as a permanent (308) redirect by
 * next.config.ts `redirects()`. Next.js keeps the query string, and `:path*`
 * keeps the rest of the path. Redirects run before proxy.ts, so a signed-out
 * visitor lands on /login with the NEW path as the return URL.
 *
 * Rules, enforced by __tests__/legacy-routes.test.ts:
 * - every destination is a page that exists, and every source is not;
 * - no chains (a destination never matches another source) and no loops;
 * - a source is listed once.
 *
 * Keep entries until at least the minor release after their sunset; old links
 * live on in bookmarks, runbooks and stored in-app notifications.
 */
import { LEGACY_SENSOR_ROUTE_REDIRECTS, type LegacyRouteRedirect } from './legacy-sensor-routes'

export type { LegacyRouteRedirect }
export { LEGACY_SENSOR_ROUTE_REDIRECTS }

/** Settings pages that moved or were retired by the Settings IA work. */
export const LEGACY_SETTINGS_ROUTE_REDIRECTS: LegacyRouteRedirect[] = [
  // "Connected Apps" was a ComingSoonPage that nothing linked to. Deleted; an
  // old bookmark lands on the integrations catalog instead of a 404.
  { source: '/settings/integrations/apps', destination: '/settings/integrations', permanent: true },
  // "CI/CD" was a ComingSoonPage (owner decision D-31). Deleted until a real
  // page exists for the API's CI snippet and quality-gate endpoints.
  { source: '/settings/integrations/cicd', destination: '/settings/integrations', permanent: true },
  // The SAML explainer stub: SSO is configured per organization in the
  // platform admin console (RFC-022), and Sign-in carries the same
  // explanation as a section.
  {
    source: '/settings/integrations/saml',
    destination: '/settings/sign-in',
    permanent: true,
  },
  // The address in notices about a loosened closing mode.
  {
    source: '/settings/closing-findings',
    destination: '/settings/finding-lifecycle',
    permanent: true,
  },
  // Personal notification settings moved to the user's own area.
  { source: '/settings/notifications', destination: '/settings/me/notifications', permanent: true },
  // Access group: identity and machine access, out of Integrations.
  {
    source: '/settings/access-control/assignment-rules',
    destination: '/settings/teams?tab=assignment-rules',
    permanent: true,
  },
  // Permission sets were removed: permissions come only from roles, and teams
  // carry only data scope. An old link lands on Roles.
  {
    source: '/settings/access-control/permission-sets/:path*',
    destination: '/settings/roles',
    permanent: true,
  },
  // The Ticket field mapping list moved into Ticketing: each connection has a
  // Field mapping button there. The query stays, so an old link with ?new=1
  // still opens the filled create dialog.
  {
    source: '/settings/integrations/ticketing/mappings',
    destination: '/settings/integrations/ticketing',
    permanent: true,
  },
  { source: '/settings/integrations/api-keys', destination: '/settings/api-keys', permanent: true },
  { source: '/settings/integrations/scim-tokens', destination: '/settings/scim', permanent: true },
  { source: '/settings/integrations/mcp', destination: '/settings/mcp', permanent: true },
  // Organization: /settings/tenant split into General and Authentication. The
  // query-conditioned rule must come first (first match wins). Exact source,
  // so /settings/tenant/create (new organization) is untouched. ?tab=storage
  // carries over to General's storage tab; ?tab=api lands on General (the
  // API & Webhooks tab is gone).
  {
    source: '/settings/tenant',
    has: [{ type: 'query', key: 'tab', value: 'security' }],
    destination: '/settings/sign-in',
    permanent: true,
  },
  { source: '/settings/tenant', destination: '/settings/general', permanent: true },
  // Sign-in and joining: Authentication, Domains, Trusted organizations and
  // SSO approvals are one page with two tabs. A link's #setting keeps working
  // (the browser carries it over a redirect without one of its own, and the
  // page opens the tab that holds it); the other three open the Joining tab
  // at their section. The API links the current pages (server/pkg/weblink,
  // whose test refuses a legacy source); notifications stored before that
  // still name the old paths.
  { source: '/settings/authentication', destination: '/settings/sign-in', permanent: true },
  {
    source: '/settings/domains',
    destination: '/settings/sign-in?tab=domains',
    permanent: true,
  },
  {
    source: '/settings/trusted-organizations',
    destination: '/settings/sign-in?tab=trusted-organizations',
    permanent: true,
  },
  {
    source: '/settings/sso-approvals',
    destination: '/settings/sign-in?tab=sso-approvals',
    permanent: true,
  },
  // Finding approvals is the Approvals page (its sections keep their ids, so a
  // link's #setting still lands; scan approval keeps its own page).
  { source: '/settings/finding-approvals', destination: '/settings/approvals', permanent: true },
  { source: '/settings/audit/:path*', destination: '/settings/audit-log/:path*', permanent: true },
  // Policies: Risk scoring says what it is; Priority rules are a CTEM working
  // object, so they leave /settings and stay in Prioritization.
  {
    source: '/settings/scoring/:path*',
    destination: '/settings/risk-scoring/:path*',
    permanent: true,
  },
  // Integrations: the Tenable connectors page says what it is.
  {
    source: '/settings/integrations/security',
    destination: '/settings/integrations/scanners',
    permanent: true,
  },
  // Scanning catalogs: configured at onboarding, rarely touched, so they live
  // in Settings › Scanning (owner decision D3). Detail and sub-pages follow.
  // Scan freeze windows became blackout policies of Scan windows (RFC-067).
  {
    source: '/settings/scanning/freeze-windows',
    destination: '/settings/scanning/scan-windows',
    permanent: true,
  },
  {
    source: '/scan-profiles/:path*',
    destination: '/settings/scanning/profiles/:path*',
    permanent: true,
  },
  {
    source: '/secret-store/:path*',
    destination: '/settings/scanning/credentials/:path*',
    permanent: true,
  },
  {
    source: '/tools/:path*',
    destination: '/settings/scanning/tools/:path*',
    permanent: true,
  },
  {
    source: '/capabilities/:path*',
    destination: '/settings/scanning/capabilities/:path*',
    permanent: true,
  },
  {
    source: '/settings/priority-rules/:path*',
    destination: '/priority-rules/:path*',
    permanent: true,
  },
]

/**
 * Validation, campaign-first: a campaign's findings, retests and report are
 * tabs of its page. An old list link that carried ?campaign= lands on that
 * campaign's tab; without it, findings go to the main Findings list filtered
 * to pentest, reports to Insights › Reports › Pentest.
 */
export const LEGACY_VALIDATION_ROUTE_REDIRECTS: LegacyRouteRedirect[] = [
  {
    source: '/pentest/findings',
    has: [{ type: 'query', key: 'campaign' }],
    destination: '/campaigns/:campaign?view=findings',
    permanent: true,
  },
  { source: '/pentest/findings', destination: '/findings?source=pentest', permanent: true },
  {
    source: '/pentest/reports',
    has: [{ type: 'query', key: 'campaign' }],
    destination: '/campaigns/:campaign?view=report',
    permanent: true,
  },
  { source: '/pentest/reports', destination: '/reports?tab=pentest', permanent: true },
  { source: '/pentest/retests', destination: '/validation/retests', permanent: true },
  // In-app notifications (api compliance/pentest.go) link to a campaign as
  // /pentest/campaigns?id=X and to a finding as /pentest/findings/X. The
  // first opened the list, the second had no page at all; a pentest finding
  // is a row of the unified findings table, so it opens at /findings/X.
  {
    source: '/pentest/campaigns',
    has: [{ type: 'query', key: 'id' }],
    destination: '/campaigns/:id',
    permanent: true,
  },
  // One Campaigns page lists every kind: the old list pages land on it,
  // filtered to their kind. One address per campaign, /campaigns/<id>: the old
  // detail addresses of each kind land on it, keeping the tab and the query.
  { source: '/pentest/campaigns/:id', destination: '/campaigns/:id', permanent: true },
  { source: '/remediation/campaigns/:id', destination: '/campaigns/:id', permanent: true },
  { source: '/pentest/campaigns', destination: '/campaigns?kind=test', permanent: true },
  { source: '/remediation/campaigns', destination: '/campaigns?kind=fix', permanent: true },
  {
    source: '/pentest/findings/:id((?!new$)[^/]+)',
    destination: '/findings/:id',
    permanent: true,
  },
  {
    source: '/pentest/mitre-coverage',
    destination: '/validation/attack-coverage',
    permanent: true,
  },
  {
    source: '/pentest/templates/:path*',
    destination: '/settings/pentest/templates/:path*',
    permanent: true,
  },
]

/**
 * Discovery pages retired by the Scoping IA (docs/ui/scoping-ia-2026-10.md, D5).
 * /attack-surface/internal and /cloud were filtered asset lists nothing linked
 * to (about 2000 lines duplicating the inventory). Each lands on the Assets
 * inventory with the same filter the page applied.
 */
export const LEGACY_DISCOVERY_ROUTE_REDIRECTS: LegacyRouteRedirect[] = [
  {
    source: '/attack-surface/internal',
    destination: '/assets?scopes=internal&types=host,database,network,container',
    permanent: true,
  },
  { source: '/attack-surface/cloud', destination: '/assets?types=cloud_account', permanent: true },
  // Scope keeps one tab row (Scope, Programs, Letters): proved domains are a
  // section of Settings > Scope, and the networks discovery looks up are a
  // section of Attack surface > Discovery.
  { source: '/scope/domain-proof', destination: '/settings/scope', permanent: true },
  { source: '/scope/networks', destination: '/attack-surface/discovery', permanent: true },
  // Exposure alerts linked to /exposures/<id>, which never had a page: the
  // exposure opens over the list. An id only, so the pages beside it
  // (/exposures/secrets) are not caught.
  {
    source: '/exposures/:id([0-9a-fA-F-]{36})',
    destination: '/exposures?exposure=:id',
    permanent: true,
  },
]

/**
 * Orphaned dashboard-total pages, deleted (owner decision D-31). Nothing linked
 * to them; each rendered the shared dashboard totals under its own heading, so
 * it looked like a feature without being one. An old bookmark lands on the
 * real page for the same question.
 */
export const LEGACY_ORPHAN_ROUTE_REDIRECTS: LegacyRouteRedirect[] = [
  // Finding trends and MTTR are on the executive summary.
  { source: '/trending', destination: '/insights/executive', permanent: true },
  { source: '/insights/analytics/mttr', destination: '/insights/executive', permanent: true },
  // Remediation progress is the remediation list.
  { source: '/progress', destination: '/remediation', permanent: true },
  // "Scenarios" derived coverage from findings; simulations live here.
  { source: '/simulation/scenarios', destination: '/attack-simulation', permanent: true },
]

/**
 * CI pipelines have their own page, CI/CD integration (api RFC-051). A verdict
 * links to /ci-runners/{run id}; that link opens the run there. The old
 * runner-sensor list (/runners) lands there too, and so does the Sensors
 * page's retired Runner mode (/sensors?mode=runner): its `pipeline`, `view`,
 * `q` and `pipeline_status` parameters mean the same on CI/CD, so a link to
 * one pipeline opens that pipeline.
 */
export const LEGACY_CI_ROUTE_REDIRECTS: LegacyRouteRedirect[] = [
  {
    source: '/ci-runners/:id',
    destination: '/ci-cd?view=runs&run=:id',
    permanent: true,
  },
  { source: '/ci-runners', destination: '/ci-cd', permanent: true },
  // The address in alerts about refused CI jobs.
  {
    source: '/settings/scanning/ci',
    destination: '/ci-cd?tab=connections&refused=1',
    permanent: true,
  },
  { source: '/runners', destination: '/ci-cd', permanent: true },
  {
    source: '/sensors',
    has: [{ type: 'query', key: 'mode', value: 'runner' }],
    destination: '/ci-cd',
    permanent: true,
  },
]

/**
 * The account area: the no-organization hub became the account's
 * Organizations page (memberships, invitations, new organization).
 */
export const LEGACY_ACCOUNT_ROUTE_REDIRECTS: LegacyRouteRedirect[] = [
  { source: '/welcome', destination: '/account/organizations', permanent: true },
  // The per-organization personal pages read the organization's data, so they
  // moved to the organization's settings, "You in this organization".
  { source: '/account/notifications', destination: '/settings/me/notifications', permanent: true },
  { source: '/account/activity', destination: '/settings/me/activity', permanent: true },
  {
    source: '/account/connected-apps',
    destination: '/settings/me/connected-apps',
    permanent: true,
  },
]

/** Prioritization pages that were merged. */
export const LEGACY_PRIORITIZATION_ROUTE_REDIRECTS: LegacyRouteRedirect[] = [
  // Exposure chains and Attack paths became one page: the chains are its first
  // page, the graph is the detail of one asset (?target=).
  { source: '/exposure-chains', destination: '/attack-paths', permanent: true },
]

/**
 * A section whose pages all live one level down has no page of its own, and
 * its bare path (typed, or the address trimmed by hand) answered 404. It lands
 * on the section's first page, or on the Settings index that lists the
 * section's pages. __tests__/legacy-routes.test.ts keeps new sections on it.
 */
export const SECTION_PARENT_REDIRECTS: LegacyRouteRedirect[] = [
  { source: '/settings/scanning', destination: '/settings', permanent: true },
  { source: '/insights', destination: '/insights/executive', permanent: true },
  { source: '/pentest', destination: '/campaigns?kind=test', permanent: true },
  { source: '/about', destination: '/about/licenses', permanent: true },
]

export const LEGACY_ROUTE_REDIRECTS: LegacyRouteRedirect[] = [
  ...LEGACY_ACCOUNT_ROUTE_REDIRECTS,
  ...LEGACY_SENSOR_ROUTE_REDIRECTS,
  ...LEGACY_SETTINGS_ROUTE_REDIRECTS,
  ...LEGACY_VALIDATION_ROUTE_REDIRECTS,
  ...LEGACY_DISCOVERY_ROUTE_REDIRECTS,
  ...LEGACY_ORPHAN_ROUTE_REDIRECTS,
  ...LEGACY_CI_ROUTE_REDIRECTS,
  ...LEGACY_PRIORITIZATION_ROUTE_REDIRECTS,
  ...SECTION_PARENT_REDIRECTS,
]

/**
 * Apply the redirect list to a URL the way Next.js does (first matching rule;
 * `:path*` keeps the rest of the path; the incoming query is appended to the
 * destination's). Returns null when no rule matches. Used by tests and by any
 * code that needs a link's current home.
 */
export function resolveLegacyRoute(
  url: string,
  rules: readonly LegacyRouteRedirect[] = LEGACY_ROUTE_REDIRECTS
): string | null {
  for (const r of rules) {
    const hit = applyLegacyRoute(r, url)
    if (hit !== null) return hit
  }
  return null
}

/** Apply one rule to `path?query`; null when it does not match. */
export function applyLegacyRoute(r: LegacyRouteRedirect, url: string): string | null {
  const [path, qs = ''] = url.split('?')
  const query = new URLSearchParams(qs)
  const captured: Record<string, string> = {}
  for (const h of r.has ?? []) {
    if (!query.has(h.key) || (h.value !== undefined && query.get(h.key) !== h.value)) return null
    // Next.js makes a `has` value without a fixed `value` available to the
    // destination as :key.
    if (h.value === undefined) captured[h.key] = query.get(h.key) ?? ''
  }
  for (const m of r.missing ?? []) {
    if (query.has(m.key) && (m.value === undefined || query.get(m.key) === m.value)) return null
  }
  const params = matchSource(r.source, path)
  if (!params) return null
  let dest = r.destination.replace('/:path*', params.rest)
  for (const [k, v] of Object.entries({ ...params.named, ...captured })) {
    dest = dest.replace(`:${k}`, encodeURIComponent(v))
  }
  const [dPath, dQs = ''] = dest.split('?')
  const merged = new URLSearchParams(dQs)
  query.forEach((v, k) => {
    if (!merged.has(k)) merged.set(k, v)
  })
  const out = merged.toString()
  return out ? `${dPath}?${out}` : dPath
}

/**
 * Match a Next.js redirect source against a path, segment by segment:
 * literals, `:name` (one segment), `:name(regex)` (one segment matching the
 * regex, e.g. `:id((?!new$)[^/]+)`) and a trailing `:path*` (the rest, zero
 * or more segments). Returns the captured params, or null.
 */
function matchSource(
  source: string,
  path: string
): { named: Record<string, string>; rest: string } | null {
  const src = splitSource(source)
  const segs = path.split('/').filter(Boolean)
  const named: Record<string, string> = {}
  for (let i = 0; i < src.length; i++) {
    const part = src[i]
    if (part === ':path*' && i === src.length - 1) {
      const rest = segs.slice(i)
      return { named, rest: rest.length ? `/${rest.join('/')}` : '' }
    }
    const seg = segs[i]
    if (seg === undefined) return null
    const param = /^:([A-Za-z_]+)(?:\((.+)\))?$/.exec(part)
    if (param) {
      if (param[2] && !new RegExp(`^(?:${param[2]})$`).test(seg)) return null
      named[param[1]] = decodeURIComponent(seg)
    } else if (part !== seg) {
      return null
    }
  }
  return segs.length === src.length ? { named, rest: '' } : null
}

/** Split a redirect source on "/" outside parentheses (a param regex may contain "/"). */
export function splitSource(source: string): string[] {
  const out: string[] = []
  let depth = 0
  let cur = ''
  for (const ch of source) {
    if (ch === '(') depth++
    if (ch === ')') depth--
    if (ch === '/' && depth === 0) {
      if (cur) out.push(cur)
      cur = ''
    } else {
      cur += ch
    }
  }
  if (cur) out.push(cur)
  return out
}
