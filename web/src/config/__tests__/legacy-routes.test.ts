/**
 * The full redirect list served by next.config.ts. Each rule is applied the way
 * Next.js applies it (exact source, or `:path*` keeping the rest of the path,
 * optional `has`/`missing` query conditions), then checked for the three ways
 * a redirect list rots: a destination that 404s, a chain (A -> B -> C costs a
 * round trip per hop and hides the real home of B), and a loop.
 */
import { describe, expect, it } from 'vitest'
import { existsSync, readdirSync, statSync } from 'node:fs'
import { join } from 'node:path'

import {
  LEGACY_ROUTE_REDIRECTS,
  applyLegacyRoute,
  resolveLegacyRoute,
  splitSource,
  type LegacyRouteRedirect,
} from '../legacy-routes'
import nextConfig from '../../../next.config'

const APP = join(__dirname, '..', '..', 'app')

/** Resolve a URL path to its page file, walking through route groups. */
function pageExists(path: string): boolean {
  const segs = path.split('?')[0].split('/').filter(Boolean)
  function walk(dir: string, rest: string[]): boolean {
    if (rest.length === 0) return existsSync(join(dir, 'page.tsx'))
    const [head, ...tail] = rest
    for (const entry of readdirSync(dir)) {
      const full = join(dir, entry)
      if (!statSync(full).isDirectory()) continue
      if (entry.startsWith('(') && entry.endsWith(')')) {
        if (walk(full, rest)) return true
      } else if (entry === head || /^\[[^.\]]+\]$/.test(entry)) {
        if (walk(full, tail)) return true
      } else if (/^\[\.\.\.[^\]]+\]$/.test(entry) || /^\[\[\.\.\.[^\]]+\]\]$/.test(entry)) {
        return true
      }
    }
    return false
  }
  return walk(APP, segs)
}

const SAMPLE_ID = '11111111-2222-4333-8444-555555555555'

const applyRule = applyLegacyRoute
const redirectOnce = (url: string) => resolveLegacyRoute(url)

/** A concrete URL that a rule's source matches. */
function sampleSource(r: LegacyRouteRedirect): string {
  const path =
    '/' +
    splitSource(r.source.replace('/:path*', ''))
      .map((seg) => (!seg.startsWith(':') ? seg : seg.includes('{36}') ? SAMPLE_ID : 'sample1'))
      .join('/')
  const q = new URLSearchParams()
  for (const h of r.has ?? []) q.set(h.key, h.value ?? 'x')
  const qs = q.toString()
  return qs ? `${path}?${qs}` : path
}

/**
 * Paths that are steps of a flow, not sections: they are only ever reached
 * with the rest of their path, so the bare path has nothing to show.
 */
const FLOW_PARENTS = new Set(['/ci-cd/github-app', '/mcp', '/mcp/confirm', '/oauth', '/onboarding'])

/** Every URL path that has pages below it and none of its own. */
function pagelessParents(): string[] {
  const found: string[] = []
  function hasPageBelow(dir: string): boolean {
    return readdirSync(dir).some((entry) => {
      const full = join(dir, entry)
      return statSync(full).isDirectory() ? hasPageBelow(full) : entry === 'page.tsx'
    })
  }
  function walk(dir: string, url: string) {
    for (const entry of readdirSync(dir)) {
      const full = join(dir, entry)
      if (!statSync(full).isDirectory()) continue
      if (/^[[_@]/.test(entry) || entry === 'api' || entry === '__tests__') continue
      if (entry.startsWith('(')) {
        walk(full, url)
        continue
      }
      const path = `${url}/${entry}`
      const own = existsSync(join(full, 'page.tsx')) || existsSync(join(full, 'route.ts'))
      if (!own && hasPageBelow(full) && !pageExists(path)) found.push(path)
      walk(full, path)
    }
  }
  walk(APP, '')
  return [...new Set(found)].sort()
}

/**
 * Old paths that match only the `[id]` page beside them. The redirect runs
 * first, and no id has such a name (ids are UUIDs), so it hides no page.
 */
const UNDER_ID_PAGE = new Set(['/settings/integrations/ticketing/mappings'])

/** A page of its own at this path, not one that only takes it as an id. */
function hasOwnPage(path: string): boolean {
  return (
    pageExists(path) &&
    !(UNDER_ID_PAGE.has(path) && !existsSync(join(APP, '(dashboard)', path, 'page.tsx')))
  )
}

describe('section paths', () => {
  // /settings/scanning answered 404 while every page of the section lives
  // under it: a section's bare path opens a page or redirects to one.
  it('a path with pages below it opens a page or redirects to one', () => {
    const dead = pagelessParents().filter(
      (path) => !FLOW_PARENTS.has(path) && resolveLegacyRoute(path) === null
    )
    expect(dead, 'add a page, or a rule to SECTION_PARENT_REDIRECTS').toEqual([])
  })

  it('/settings/scanning opens the Settings index', () => {
    expect(resolveLegacyRoute('/settings/scanning')).toBe('/settings')
    expect(resolveLegacyRoute('/settings/scanning/profiles')).toBeNull()
  })
})

describe('legacy route redirects', () => {
  it('next.config serves exactly this list', async () => {
    expect(await nextConfig.redirects?.()).toEqual(LEGACY_ROUTE_REDIRECTS)
  })

  it('are all permanent (308)', () => {
    expect(LEGACY_ROUTE_REDIRECTS.every((r) => r.permanent === true)).toBe(true)
  })

  it('list each source + condition once', () => {
    const keys = LEGACY_ROUTE_REDIRECTS.map((r) => JSON.stringify([r.source, r.has, r.missing]))
    expect(new Set(keys).size).toBe(keys.length)
  })

  for (const r of LEGACY_ROUTE_REDIRECTS) {
    const from = sampleSource(r)
    describe(`${from}`, () => {
      const to = applyRule(r, from)

      it('is matched by its own rule, and the first matching rule is this one', () => {
        expect(to).not.toBeNull()
        expect(redirectOnce(from)).toBe(to)
      })

      it('lands on a page that exists', () => {
        expect(pageExists(to!), `${from} -> ${to}: no page`).toBe(true)
      })

      it('lands in one hop (no chain, no loop)', () => {
        expect(redirectOnce(to!), `${from} -> ${to} -> ${redirectOnce(to!)}`).toBeNull()
      })

      if (!r.has && !r.missing) {
        it('replaces a page that is gone', () => {
          expect(hasOwnPage(from), `${from} still has a page, so the redirect hides it`).toBe(false)
        })
      }
    })
  }

  it('keeps the rest of the path and the query string', () => {
    expect(redirectOnce('/agents/abc?status=offline')).toBe('/sensors/abc?status=offline')
    expect(redirectOnce('/settings/integrations/apps?x=1')).toBe('/settings/integrations?x=1')
    expect(redirectOnce('/settings/integrations')).toBeNull()
    // Validation, campaign-first.
    expect(redirectOnce('/pentest/findings')).toBe('/findings?source=pentest')
    expect(redirectOnce('/pentest/findings?campaign=c1')).toBe(
      '/campaigns/c1?view=findings&campaign=c1'
    )
    expect(redirectOnce('/pentest/findings/new?campaign=c1')).toBeNull()
    expect(redirectOnce('/pentest/reports')).toBe('/reports?tab=pentest')
    expect(redirectOnce('/pentest/reports?campaign=c1')).toBe(
      '/campaigns/c1?view=report&campaign=c1'
    )
    expect(redirectOnce('/pentest/retests?tab=history')).toBe('/validation/retests?tab=history')
    expect(redirectOnce('/pentest/mitre-coverage')).toBe('/validation/attack-coverage')
    expect(redirectOnce('/pentest/templates/abc/edit')).toBe('/settings/pentest/templates/abc/edit')
    expect(redirectOnce('/pentest/campaigns')).toBe('/campaigns?kind=test')
    expect(redirectOnce('/remediation/campaigns?type=emergency')).toBe(
      '/campaigns?kind=fix&type=emergency'
    )
    // One address per campaign: every old detail address lands on /campaigns/<id>
    // with its view and query.
    expect(redirectOnce('/pentest/campaigns/c9')).toBe('/campaigns/c9')
    expect(redirectOnce('/pentest/campaigns/c9?view=retests')).toBe('/campaigns/c9?view=retests')
    expect(redirectOnce('/pentest/campaigns/c9?view=report&x=1')).toBe(
      '/campaigns/c9?view=report&x=1'
    )
    expect(redirectOnce('/remediation/campaigns/c9')).toBe('/campaigns/c9')
    expect(redirectOnce('/remediation/campaigns/c9?view=people')).toBe('/campaigns/c9?view=people')
    // Notification deep links.
    expect(redirectOnce('/pentest/campaigns?id=c9')).toBe('/campaigns/c9?id=c9')
    expect(redirectOnce('/pentest/findings/f7')).toBe('/findings/f7')
    expect(redirectOnce('/pentest/findings/new')).toBeNull()
    expect(redirectOnce('/pentest/findings/f7/edit')).toBeNull()
    expect(redirectOnce('/settings/notifications')).toBe('/settings/me/notifications')
    // Renamed pages have no redirect; these three led to pages that do not exist.
    expect(redirectOnce('/settings/users')).toBeNull()
    expect(redirectOnce('/settings/access-control/groups/abc')).toBeNull()
    expect(redirectOnce('/scanner-templates/abc')).toBeNull()
    expect(redirectOnce('/settings/access-control/assignment-rules')).toBe(
      '/settings/teams?tab=assignment-rules'
    )
    expect(redirectOnce('/settings/access-control/permission-sets')).toBe('/settings/roles')
    expect(redirectOnce('/settings/tenant')).toBe('/settings/general')
    expect(redirectOnce('/settings/tenant?tab=storage')).toBe('/settings/general?tab=storage')
    expect(redirectOnce('/settings/tenant?tab=security')).toBe('/settings/sign-in?tab=security')
    // Sign-in and joining: four pages became one with two tabs.
    expect(redirectOnce('/settings/authentication')).toBe('/settings/sign-in')
    expect(redirectOnce('/settings/integrations/saml')).toBe('/settings/sign-in')
    expect(redirectOnce('/settings/domains')).toBe('/settings/sign-in?tab=domains')
    expect(redirectOnce('/settings/trusted-organizations')).toBe(
      '/settings/sign-in?tab=trusted-organizations'
    )
    expect(redirectOnce('/settings/sso-approvals')).toBe('/settings/sign-in?tab=sso-approvals')
    expect(redirectOnce('/settings/tenant/create')).toBeNull()
    // Finding approvals became Approvals; scan approval keeps its page.
    expect(redirectOnce('/settings/finding-approvals')).toBe('/settings/approvals')
    expect(redirectOnce('/settings/finding-approvals?x=1')).toBe('/settings/approvals?x=1')
    expect(redirectOnce('/settings/scanning/scan-approval')).toBeNull()
    expect(redirectOnce('/settings/audit')).toBe('/settings/audit-log')
    expect(redirectOnce('/settings/scoring')).toBe('/settings/risk-scoring')
    expect(redirectOnce('/secret-store')).toBe('/settings/scanning/credentials')
    expect(redirectOnce('/scan-profiles/p1?tab=x')).toBe('/settings/scanning/profiles/p1?tab=x')
    expect(redirectOnce('/tools')).toBe('/settings/scanning/tools')
    expect(redirectOnce('/toolsx')).toBeNull()
    expect(redirectOnce('/settings/priority-rules/x?y=1')).toBe('/priority-rules/x?y=1')
    // Orphaned dashboard-total pages, deleted (D-31).
    expect(redirectOnce('/trending')).toBe('/insights/executive')
    expect(redirectOnce('/insights/analytics/mttr')).toBe('/insights/executive')
    expect(redirectOnce('/progress')).toBe('/remediation')
    expect(redirectOnce('/simulation/scenarios')).toBe('/attack-simulation')
  })
})

describe('the Ticket field mapping list moved into Ticketing', () => {
  it('redirects the old list to Ticketing and keeps the query', () => {
    expect(redirectOnce('/settings/integrations/ticketing/mappings')).toBe(
      '/settings/integrations/ticketing'
    )
    expect(
      redirectOnce(
        '/settings/integrations/ticketing/mappings?new=1&integration=A&kind=task&project=SEC&type=10043'
      )
    ).toBe('/settings/integrations/ticketing?new=1&integration=A&kind=task&project=SEC&type=10043')
  })

  it('leaves one mapping and the Ticketing page alone', () => {
    expect(redirectOnce('/settings/integrations/ticketing/mappings/abc')).toBeNull()
    expect(redirectOnce('/settings/integrations/ticketing')).toBeNull()
  })

  it('the old list is no page and no chain', () => {
    expect(hasOwnPage('/settings/integrations/ticketing/mappings')).toBe(false)
    expect(pageExists('/settings/integrations/ticketing')).toBe(true)
  })

  it('leads the former exposure chains page to the attack paths list', () => {
    expect(redirectOnce('/exposure-chains')).toBe('/attack-paths')
    expect(redirectOnce('/exposure-chains?q=vpn')).toBe('/attack-paths?q=vpn')
    expect(redirectOnce('/attack-paths?target=a1&view=list')).toBeNull()
  })

  it('opens what stored alerts linked to at addresses without a page', () => {
    expect(redirectOnce(`/exposures/${SAMPLE_ID}?org=o1`)).toBe(
      `/exposures?exposure=${SAMPLE_ID}&org=o1`
    )
    expect(redirectOnce('/exposures/secrets')).toBeNull()
    expect(redirectOnce('/settings/scanning/ci')).toBe('/ci-cd?tab=connections&refused=1')
    expect(redirectOnce('/settings/closing-findings')).toBe('/settings/finding-lifecycle')
  })
})
