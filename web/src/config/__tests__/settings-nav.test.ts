/**
 * The settings nav config (src/config/settings-nav.ts) against the app tree,
 * the route guard, the i18n catalogs and the old Settings sidebar group.
 */
import { describe, expect, it } from 'vitest'
import { existsSync, readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'

import {
  activeSettingsItem,
  isSettingsShellPath,
  matchesSettingsQuery,
  settingsNav,
  settingsNavItems,
} from '../settings-nav'
import { matchRoutePermission } from '../route-permissions'
import { resolveLegacyRoute } from '../legacy-routes'
import { sidebarData } from '../sidebar-data'
import { en, vi } from '@/lib/i18n/dictionaries'
import type { NavCollapsible, NavItem } from '@/components/types'

const APP_DIR = join(process.cwd(), 'src', 'app')

/** Every literal id="…" in the app and feature components (anchor targets). */
const SOURCE_IDS: Set<string> = (() => {
  const ids = new Set<string>()
  const walk = (dir: string) => {
    for (const dirent of readdirSync(dir, { withFileTypes: true })) {
      const entry = dirent.name
      const full = join(dir, entry)
      if (dirent.isDirectory()) {
        if (entry !== '__tests__' && entry !== 'node_modules') walk(full)
      } else if (entry.endsWith('.tsx')) {
        for (const m of readFileSync(full, 'utf8').matchAll(/\bid="([a-z0-9-]+)"/g)) ids.add(m[1])
      }
    }
  }
  walk(join(process.cwd(), 'src', 'app'))
  walk(join(process.cwd(), 'src', 'features'))
  return ids
})()

/** Resolve a URL to its page file through route groups (see sidebar-no-scaffolds). */
function findPageFile(url: string): string | null {
  function walk(dir: string, rest: string[]): string | null {
    if (rest.length === 0) {
      const page = join(dir, 'page.tsx')
      return existsSync(page) ? page : null
    }
    const [head, ...tail] = rest
    for (const dirent of readdirSync(dir, { withFileTypes: true })) {
      const entry = dirent.name
      const full = join(dir, entry)
      if (!dirent.isDirectory()) continue
      if (entry.startsWith('(') && entry.endsWith(')')) {
        const hit = walk(full, rest)
        if (hit) return hit
      } else if (entry === head) {
        const hit = walk(full, tail)
        if (hit) return hit
      }
    }
    return null
  }
  return walk(APP_DIR, url.split('?')[0].split('/').filter(Boolean))
}

/** Static page URLs under a prefix (dynamic segments skipped). */
function staticPagesUnder(prefix: string): string[] {
  const out: string[] = []
  function walk(dir: string, segs: string[]) {
    for (const dirent of readdirSync(dir, { withFileTypes: true })) {
      const entry = dirent.name
      const full = join(dir, entry)
      if (dirent.isDirectory()) {
        if (entry.startsWith('[')) continue
        const grouped = entry.startsWith('(') && entry.endsWith(')')
        walk(full, grouped ? segs : [...segs, entry])
      } else if (entry === 'page.tsx') {
        out.push('/' + segs.join('/'))
      }
    }
  }
  walk(APP_DIR, [])
  return out.filter((u) => u === prefix || u.startsWith(`${prefix}/`))
}

const isMembership = (url: string) => url === '/settings/me' || url.startsWith('/settings/me/')
const isAccountArea = (url: string) => url === '/account' || url.startsWith('/account/')

describe('settings nav config', () => {
  // The groups of the redesign's boards: each is the task a person comes with.
  it('has the nine groups in order', () => {
    expect(settingsNav.map((g) => g.id)).toEqual([
      'membership',
      'organization',
      'access',
      'oversight',
      'approvals',
      'findings',
      'scanning',
      'tools',
      'integrations',
    ])
  })

  // The person inside this organization: "Your membership" holds every
  // /settings/me page and nothing else. The person's own account (/account)
  // is a separate area with its own navigation, never in this rail.
  it('keeps membership pages in Your membership and the account area out', () => {
    for (const group of settingsNav) {
      for (const item of group.items) {
        expect(isMembership(item.url), `${group.id} > ${item.id}`).toBe(group.id === 'membership')
        expect(isAccountArea(item.url), `${group.id} > ${item.id}`).toBe(false)
      }
    }
  })

  // Sections in each group, in order (research 369; undefined = the
  // untitled first section).
  it('has the decided sections in order', () => {
    const sections = Object.fromEntries(
      settingsNav.map((g) => [g.id, [...new Set(g.items.map((i) => i.section))]])
    )
    expect(sections).toEqual({
      membership: [undefined],
      organization: [undefined],
      access: [undefined],
      oversight: [undefined],
      approvals: [undefined],
      findings: [undefined, 'risk', 'assets'],
      scanning: [undefined],
      tools: [undefined, 'detection', 'content'],
      integrations: [undefined],
    })
  })

  // Items research 369 moved: each sits with the task it serves.
  it.each([
    ['members', 'access', undefined],
    ['scim', 'access', undefined],
    ['mcp', 'access', undefined],
    ['service-accounts', 'access', undefined],
    ['api-keys', 'access', undefined],
    ['sign-in', 'oversight', undefined],
    ['security-overview', 'oversight', undefined],
    ['audit-log', 'oversight', undefined],
    ['support-access', 'oversight', undefined],
    ['approvals', 'approvals', undefined],
    ['scan-approval', 'scanning', undefined],
    ['risk-scoring', 'findings', 'risk'],
    ['license-policy', 'findings', 'risk'],
    ['scan-profiles', 'scanning', undefined],
    ['tools', 'tools', undefined],
    ['tool-defaults', 'tools', undefined],
    ['capabilities', 'tools', undefined],
    ['sensor-products', 'tools', undefined],
    ['proxies', 'tools', undefined],
    // The catalog first, then what is drawn from it (research/504: these four had no visible place).
    ['content', 'tools', 'detection'],
    ['scanner-templates', 'tools', 'detection'],
    ['detectionRules', 'tools', 'detection'],
    ['wordlists', 'tools', 'detection'],
  ])('%s is in %s > %s', (id, groupId, section) => {
    const group = settingsNav.find((g) => g.items.some((i) => i.id === id))
    expect(group?.id).toBe(groupId)
    expect(group?.items.find((i) => i.id === id)?.section).toBe(section)
  })

  // A page of a module that is off must not open by its address either: it
  // would ask for lists the API refuses.
  it.each(['content', 'scanner-templates', 'detectionRules', 'wordlists'])(
    '%s asks for its module in the menu and at its address',
    (id) => {
      const item = settingsNavItems.find((i) => i.id === id)
      expect(item?.module).toBe('scanner_templates')
      expect(matchRoutePermission(item!.url)?.module).toBe(item?.module)
    }
  )

  // Plain words in the rail: "and", never "&" (group and page names).
  it('names groups and pages with "and", never "&"', () => {
    const titles = [...settingsNav.map((g) => g.title), ...settingsNavItems.map((i) => i.title)]
    expect(titles.filter((title) => title.includes('&'))).toEqual([])
  })

  it('has unique ids and urls', () => {
    const ids = settingsNavItems.map((i) => i.id)
    const urls = settingsNavItems.map((i) => i.url)
    expect(new Set(ids).size).toBe(ids.length)
    expect(new Set(urls).size).toBe(urls.length)
  })

  // The boards draw Approvals as a group of its own holding one page; every
  // other group keeps at least two items.
  const ONE_ITEM_GROUPS = ['approvals']

  it('only Approvals is a one-item group', () => {
    expect(settingsNav.filter((g) => g.items.length === 1).map((g) => g.id)).toEqual(
      ONE_ITEM_GROUPS
    )
  })

  for (const group of settingsNav) {
    // Keep groups scannable: a long group is split into titled sections of 2
    // to 10, its first section untitled, each section's items contiguous.
    const min = ONE_ITEM_GROUPS.includes(group.id) ? 1 : 2
    it(`group "${group.title}" has ${min} to 10 items per section`, () => {
      const chunks: { section?: string; n: number }[] = []
      for (const item of group.items) {
        const last = chunks.at(-1)
        if (last && last.section === item.section) last.n++
        else chunks.push({ section: item.section, n: 1 })
      }
      expect(chunks[0].section, 'the first section is untitled').toBeUndefined()
      const ids = chunks.map((c) => c.section)
      expect(new Set(ids).size, 'a section appears once').toBe(ids.length)
      for (const c of chunks) {
        expect(c.n, String(c.section)).toBeGreaterThanOrEqual(min)
        expect(c.n, String(c.section)).toBeLessThanOrEqual(10)
      }
    })
  }

  it('section titles have en and vi strings', () => {
    for (const item of settingsNavItems) {
      if (!item.section) continue
      expect((en as Record<string, string>)[`settings.section.${item.section}`]).toBeTruthy()
      expect((vi as Record<string, string>)[`settings.section.${item.section}`]).toBeTruthy()
    }
  })

  it('titles are sentence case (acronyms allowed)', () => {
    const titles = [...settingsNav.map((g) => g.title), ...settingsNavItems.map((i) => i.title)]
    for (const title of titles) {
      const [first, ...rest] = title.split(' ')
      expect(first[0], title).toBe(first[0].toUpperCase())
      for (const word of rest) {
        const ok = word === word.toLowerCase() || /^\(?[A-Z0-9/]{2,}\)?$/.test(word)
        expect(ok, `"${title}": "${word}" is not sentence case`).toBe(true)
      }
    }
  })
})

describe('every settings item', () => {
  for (const item of settingsNavItems) {
    describe(`${item.title} (${item.url})`, () => {
      const file = findPageFile(item.url)

      it('has a page', () => {
        expect(file, `${item.url} has no page.tsx`).not.toBeNull()
      })

      it('is not a scaffold', () => {
        if (!file) return
        const src = readFileSync(file, 'utf8')
        expect(src.includes('useDashboardStats'), `${item.url} reads only dashboard totals`).toBe(
          false
        )
      })

      it('has a "Soon" badge exactly when the page is a ComingSoonPage', () => {
        if (!file) return
        const placeholder = readFileSync(file, 'utf8').includes('ComingSoonPage')
        expect(item.badge === 'Soon', `${item.url}: badge vs page disagree`).toBe(placeholder)
      })

      it('asks for what the route guard enforces', () => {
        const guard = matchRoutePermission(item.url)
        if (isMembership(item.url) || !item.permission) {
          // The user's own pages: no permission in the nav, none in the guard.
          expect(guard, `${item.url} is personal but the guard gates it`).toBeUndefined()
          expect(item.permission).toBeUndefined()
          expect(item.module).toBeUndefined()
          return
        }
        expect(guard, `${item.url} has no route-permissions entry`).toBeDefined()
        expect(item.permission).toBe(guard!.permission)
        expect(item.module).toBe(guard!.module)
      })

      it('has en and vi strings', () => {
        for (const dict of [en, vi] as Record<string, string>[]) {
          expect(dict[`settings.item.${item.id}`], `settings.item.${item.id}`).toBeTruthy()
          expect(dict[`settings.desc.${item.id}`], `settings.desc.${item.id}`).toBeTruthy()
        }
        expect((en as Record<string, string>)[`settings.item.${item.id}`]).toBe(item.title)
      })

      it('anchors: unique ids, en (equal to the title) and vi strings, an element with that id', () => {
        const ids = (item.anchors ?? []).map((a) => a.id)
        expect(new Set(ids).size).toBe(ids.length)
        for (const a of item.anchors ?? []) {
          expect(a.id).toMatch(/^[a-z0-9][a-z0-9-]*$/)
          const key = `settings.anchor.${item.id}.${a.id}`
          expect((en as Record<string, string>)[key], key).toBe(a.title)
          expect((vi as Record<string, string>)[key], key).toBeTruthy()
          expect(SOURCE_IDS.has(a.id), `no element with id="${a.id}" in src`).toBe(true)
        }
      })
    })
  }

  it('group titles have en and vi strings', () => {
    for (const g of settingsNav) {
      expect((en as Record<string, string>)[`settings.group.${g.id}`]).toBe(g.title)
      expect((vi as Record<string, string>)[`settings.group.${g.id}`]).toBeTruthy()
    }
  })
})

describe('/account pages are ungated', () => {
  for (const url of staticPagesUnder('/account')) {
    it(url, () => {
      expect(matchRoutePermission(url)).toBeUndefined()
    })
  }
})

// CI trust, gate policy and break-glass live on the CI/CD integration page
// (/ci-cd, Trust and gate tab). The old settings copy is gone, with no
// redirect, and must not come back beside it.
describe('CI/CD settings have one home', () => {
  it('has no /settings/scanning/ci page, nav item or route guard', () => {
    expect(findPageFile('/settings/scanning/ci')).toBeNull()
    expect(settingsNavItems.some((i) => i.url === '/settings/scanning/ci')).toBe(false)
    expect(matchRoutePermission('/settings/scanning/ci')).toBeUndefined()
  })
})

describe('settings shell', () => {
  it('owns /settings and every item url (with sub-pages)', () => {
    for (const p of [
      '/settings',
      '/settings/members',
      '/settings/integrations/notifications/history',
      '/settings/me',
      '/settings/me/activity',
      '/settings/scanning/profiles',
      '/settings/scanning/profiles/abc',
      '/settings/scanning/credentials',
      '/settings/scanning/tools',
      '/settings/scanning/capabilities',
    ]) {
      expect(isSettingsShellPath(p), p).toBe(true)
    }
  })

  it('leaves the account area to its own shell', () => {
    for (const p of ['/account', '/account/security', '/account/organizations']) {
      expect(isSettingsShellPath(p), p).toBe(false)
      expect(activeSettingsItem(p), p).toBeUndefined()
    }
  })

  it('leaves the app sidebar on app pages, Priority rules and org creation', () => {
    // Priority rules now live at /priority-rules (the old /settings path 308s).
    for (const p of [
      '/',
      '/scans',
      '/sensors',
      '/scan-profiles',
      '/priority-rules',
      '/priority-rules/abc',
      '/settings/tenant/create',
    ]) {
      expect(isSettingsShellPath(p), p).toBe(false)
    }
  })

  it('marks the deepest matching item current', () => {
    expect(activeSettingsItem('/settings/integrations')?.id).toBe('all-integrations')
    expect(activeSettingsItem('/settings/integrations/scm')?.id).toBe('source-control')
    expect(activeSettingsItem('/settings/integrations/notifications/outbox')?.id).toBe(
      'notification-channels'
    )
    expect(activeSettingsItem('/settings/me')?.id).toBe('membership')
    expect(activeSettingsItem('/settings/me/activity')?.id).toBe('activity')
    expect(activeSettingsItem('/settings/scanning/profiles/123')?.id).toBe('scan-profiles')
  })

  it('every static page in the shell is an item, a sub-page of one, or a known exception', () => {
    // Deliberately not in the rail:
    const EXCEPTIONS = new Set<string>([])
    const pages = [...staticPagesUnder('/settings'), ...staticPagesUnder('/account')].filter(
      (u) => u !== '/settings' && isSettingsShellPath(u)
    )
    const orphans = pages.filter((u) => !EXCEPTIONS.has(u) && !activeSettingsItem(u))
    expect(orphans, 'settings pages with no rail entry').toEqual([])
  })
})

describe('rule sources', () => {
  it('has no nav entry or page until the rule sources screen exists', () => {
    // The old Template sources API is gone; its page would only show errors.
    expect(settingsNavItems.filter((i) => i.url.includes('template-sources'))).toEqual([])
    expect(findPageFile('/settings/scanning/template-sources')).toBeNull()
  })
})

describe('nothing left the command palette', () => {
  // Every destination of the old sidebar "Settings" group and the user menus.
  const FORMER_SETTINGS_URLS = [
    '/sensors',
    '/capabilities',
    '/tools',
    '/secret-store',
    '/scan-profiles',
    '/settings/tenant',
    '/settings/roles',
    '/settings/access-control/assignment-rules',
    '/settings/audit',
    '/settings/scoring',
    '/settings/asset-lifecycle',
    '/settings/modules',
    '/settings/pentest',
    '/settings/sla-policies',
    '/settings/integrations',
    '/settings/integrations/scm',
    '/settings/integrations/notifications',
    '/settings/integrations/cicd',
    '/settings/integrations/ticketing',
    '/settings/integrations/siem',
    '/settings/integrations/scim-tokens',
    '/settings/integrations/mcp',
    '/account/notifications', // was /settings/notifications (308), now /settings/me/notifications
    '/account/activity',
  ]

  function sidebarUrls(): string[] {
    const urls: string[] = []
    for (const g of sidebarData.navGroups) {
      for (const item of g.items as NavItem[]) {
        if (Array.isArray((item as NavCollapsible).items)) {
          for (const c of (item as NavCollapsible).items) urls.push(String(c.url))
        } else {
          urls.push(String((item as { url: string }).url))
        }
      }
    }
    return urls
  }

  it('each is in the main sidebar or the settings nav (both feed ⌘K), at its current URL', () => {
    const indexed = new Set([...sidebarUrls(), ...settingsNavItems.map((i) => i.url)])
    // A moved page counts through its 308 (the query part, e.g. a tab, is dropped).
    const current = (u: string) => (resolveLegacyRoute(u) ?? u).split('?')[0]
    expect(FORMER_SETTINGS_URLS.filter((u) => !indexed.has(current(u)))).toEqual([])
  })

  it('the main sidebar has no settings pages; its one Settings link is pinned in the footer', () => {
    const urls = sidebarUrls()
    // Settings left the scrolling nav for the footer (sidebar-footer-links.tsx),
    // and the command palette indexes the /settings overview itself.
    expect(urls.filter((u) => u === '/settings')).toEqual([])
    const footer = readFileSync(
      join(process.cwd(), 'src/components/layout/sidebar-footer-links.tsx'),
      'utf8'
    )
    expect(footer).toContain('href="/settings"')
    expect(readFileSync(join(process.cwd(), 'src/components/command-menu.tsx'), 'utf8')).toContain(
      "router.push('/settings')"
    )
    const settingsUrls = new Set(settingsNavItems.map((i) => i.url))
    expect(urls.filter((u) => settingsUrls.has(u))).toEqual([])
    expect(sidebarData.navGroups.some((g) => g.title === 'Settings')).toBe(false)
  })
})

describe('filter', () => {
  const item = settingsNavItems.find((i) => i.id === 'api-keys')!
  const labels = { title: 'API keys', description: item.description, group: 'Access' }

  it('matches title, description, group and keywords, case-insensitively', () => {
    expect(matchesSettingsQuery(item, 'api', labels)).toBe(true)
    expect(matchesSettingsQuery(item, 'TOKEN', labels)).toBe(true)
    expect(matchesSettingsQuery(item, 'access keys', labels)).toBe(true)
    expect(matchesSettingsQuery(item, 'splunk', labels)).toBe(false)
    expect(matchesSettingsQuery(item, '   ', labels)).toBe(true)
  })

  it('ignores accents (Vietnamese labels)', () => {
    expect(
      matchesSettingsQuery(item, 'khoa', { title: 'Khóa API', description: '', group: '' })
    ).toBe(true)
  })
})

describe('nav label equals page title (owner decision D7)', () => {
  // [nav item id, dictionary key of the page title it opens]
  const PAGES: Array<[string, string]> = [['scanner-content', 'sensors.contentPolicy.page.title']]

  it.each(PAGES)('%s: the rail label is the page title in en and vi', (id, titleKey) => {
    const item = settingsNavItems.find((i) => i.id === id)
    expect(item).toBeTruthy()
    expect(item!.title).toBe((en as Record<string, string>)[titleKey])
    expect((en as Record<string, string>)[`settings.item.${id}`]).toBe(
      (en as Record<string, string>)[titleKey]
    )
    expect((vi as Record<string, string>)[`settings.item.${id}`]).toBe(
      (vi as Record<string, string>)[titleKey]
    )
  })
})

describe('Ticketing owns field mapping', () => {
  it('has one Ticketing item and no separate Ticket field mapping item', () => {
    const ids = settingsNavItems.map((i) => i.id)
    expect(ids).toContain('ticketing')
    expect(ids).not.toContain('ticket-field-mapping')
    expect(settingsNavItems.filter((i) => i.title === 'Ticket field mapping')).toEqual([])
    expect(settingsNavItems.filter((i) => i.url.includes('/ticketing/mappings'))).toEqual([])
  })

  it('finds Ticketing by field mapping, fields, workflow and status', () => {
    const item = settingsNavItems.find((i) => i.id === 'ticketing')!
    for (const word of ['field mapping', 'fields', 'workflow', 'status']) {
      const labels = { title: item.title, description: '', group: '' }
      expect(matchesSettingsQuery(item, word, labels), `"${word}" does not find Ticketing`).toBe(
        true
      )
    }
  })

  it('has a Field mapping anchor that scrolls to the list', () => {
    const item = settingsNavItems.find((i) => i.id === 'ticketing')!
    expect(item.anchors?.map((a) => a.id)).toContain('field-mapping')
  })
})
