/**
 * @vitest-environment node
 */
/**
 * A person with an account and no organization yet (an account-only session)
 * must reach every page that exists for exactly that person: their account
 * settings, the invitations that give them an organization, and sign-out.
 * The page list is read from the app's route tree, so a new page outside the
 * organization area cannot be added without deciding here whether such a
 * session may open it (issue 4802: the ownership-invitation page was missing
 * from the proxy's list, and the first owner of a fresh install could not
 * accept their invitation).
 */
import { readdirSync } from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'

import { decideAuth, isPublicRoute, type CookieReader } from '../auth'
import { ACCOUNT_HOME_PATH } from '../config'

const APP = path.resolve(__dirname, '../../../app')
// Built at runtime so secret scanners do not read a literal token.
const JWT = ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiJ1MSJ9', 'c2lnbmF0dXJl'].join('.')
const cookies: Record<string, string> = {
  refresh_token: JWT,
  auth_token: JWT,
  app_account_only: '1',
}
const jar: CookieReader = (name) => cookies[name]

/** Every page route outside the organization area `(dashboard)`, as a URL path. */
function pageRoutes(dir: string, segments: string[] = []): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    if (entry.name === 'api' || (segments.length === 0 && entry.name === '(dashboard)')) return []
    if (entry.isFile()) return entry.name === 'page.tsx' ? ['/' + segments.join('/')] : []
    const isGroup = entry.name.startsWith('(')
    return pageRoutes(path.join(dir, entry.name), isGroup ? segments : [...segments, entry.name])
  })
}

/** Fill a dynamic segment with a sample value. */
const concrete = (route: string) => route.replace(/\[[^\]]+\]/g, 'sample')

/**
 * Pages outside the organization area that an account-only session is sent
 * away from on purpose, each with its reason. Anything else that needs a
 * session must open.
 */
const REDIRECTED_ON_PURPOSE: Record<string, string> = {
  '/select-tenant': 'it picks among organizations the person belongs to; there is none',
  '/onboarding/create-team': 'creating an organization starts from the account organizations page',
  '/oauth/consent': 'the consent step of a sign-in that is made inside an organization',
  '/oauth/device': 'the device sign-in step of a sign-in made inside an organization',
  '/mcp/confirm/[id]': 'a tool connection to an organization',
}

describe('an account-only session reaches every page meant for it', () => {
  const routes = pageRoutes(APP).filter((r) => !isPublicRoute(concrete(r)))

  it('finds the pages (the walk is not empty)', () => {
    expect(routes).toEqual(expect.arrayContaining(['/account', '/ownership-invitations']))
  })

  it.each(routes.filter((r) => !(r in REDIRECTED_ON_PURPOSE)))('%s opens', (route) => {
    expect(decideAuth({ pathname: concrete(route), search: '', cookie: jar })).toEqual({
      type: 'allow',
    })
  })

  it.each(Object.keys(REDIRECTED_ON_PURPOSE))(
    '%s is sent to the account home on purpose',
    (route) => {
      expect(routes, 'a stale exclusion: the page no longer exists').toContain(route)
      expect(decideAuth({ pathname: concrete(route), search: '', cookie: jar })).toEqual({
        type: 'redirect',
        location: ACCOUNT_HOME_PATH,
        clearCookies: [],
      })
    }
  )

  it('lets sign-out and the account API through (they answer for themselves)', () => {
    for (const pathname of ['/api/auth/logout', '/api/v1/me/ownership-invitations']) {
      expect(decideAuth({ pathname, search: '', cookie: jar })).toEqual({ type: 'allow' })
    }
  })
})
