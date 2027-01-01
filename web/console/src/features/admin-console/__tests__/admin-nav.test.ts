import { existsSync } from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'
import { mergeConsoleNav } from '@/lib/extension/merge'
import en from '@/lib/i18n/dictionaries/en/admin.json'
import vi from '@/lib/i18n/dictionaries/vi/admin.json'
import nextConfig from '../../../../next.config'
import { adminNav } from '../config/admin-nav'
import { MOVED_CONSOLE_ADDRESSES } from '../config/moved-addresses'
import {
  activeNavUrl,
  isSettingsRailPath,
  mainNavSections,
  settingsRailSections,
  visibleAdminNav,
} from '../lib/admin-nav-visibility'
import type { AdminIdentity } from '../types'

const owner: AdminIdentity = {
  id: 'a',
  email: 'a@x',
  name: 'A',
  role: 'readonly',
  max_role: 'super_admin',
}

/**
 * The menu, row by row. A page that is not merged yet keeps its own row next to
 * the page that will take it; each merge drops its rows from this list.
 */
const MENU: [group: string, rows: string[]][] = [
  ['', ['Overview']],
  [
    'Customers',
    ['Organizations', 'Users', 'Requests', 'Sign-ups', 'Support access', 'Maintenance notices'],
  ],
  ['Scanning', ['Platform sensors', 'Vulnerability data']],
  [
    'System',
    [
      'System health',
      'Software updates',
      'Administrators',
      'Roles',
      'Sessions',
      'Approvals',
      'Activity',
    ],
  ],
]

const SETTINGS: [group: string, rows: string[]][] = [
  [
    'Everyday',
    [
      'Email',
      'Alerts',
      'Sign-up',
      'Social login',
      'Sign-in',
      'CAPTCHA',
      'Limits',
      'Two-factor',
      'Leaked credentials',
      'Scan approval',
      'AI provider',
      'AI applications',
    ],
  ],
  [
    'When needed',
    [
      'Administrator sign-in',
      'Scan identification',
      'Platform scanning',
      'Private networks',
      'Outbound connections',
      'Legal and contact',
    ],
  ],
  [
    'Advanced',
    [
      'Content packs',
      'Content catalog',
      'Target mappings',
      'Keys and certificates',
      'All settings',
    ],
  ],
]

const shown = (sections: typeof adminNav) =>
  sections.map((s) => [s.title ?? '', s.items.filter((i) => !i.hideInSidebar).map((i) => i.title)])

describe('console menu', () => {
  it('lists these rows in the main sidebar, in this order', () => {
    expect(shown(mainNavSections(adminNav))).toEqual(MENU)
  })

  it('lists these rows in the settings rail, in this order', () => {
    expect(shown(settingsRailSections(adminNav))).toEqual(SETTINGS)
  })

  it.each([
    ['en', en],
    ['vi', vi],
  ])('has a translation for every name, none used twice (%s)', (_, dict) => {
    const names = adminNav.flatMap((s) =>
      s.items.map((i) => (dict as Record<string, string>)[i.i18nKey])
    )
    expect(names.filter((n) => !n)).toEqual([])
    expect(names.filter((n, i) => names.indexOf(n) !== i)).toEqual([])
  })

  it('has one English wording per row, the one in the catalog', () => {
    for (const item of adminNav.flatMap((s) => s.items)) {
      expect((en as Record<string, string>)[item.i18nKey]).toBe(item.title)
    }
  })

  it('lists every page once', () => {
    const urls = adminNav.flatMap((s) => s.items.map((i) => i.url))
    expect(new Set(urls).size).toBe(urls.length)
  })
})

const APP = path.resolve(__dirname, '../../../app/(console)')
const pageExists = (url: string) => existsSync(path.join(APP, url.split(/[?#]/)[0], 'page.tsx'))

describe('console addresses that moved', () => {
  it('answers each old address with one permanent redirect to a page that exists', async () => {
    const redirects = await nextConfig.redirects!()
    expect(redirects).toEqual(
      Object.entries(MOVED_CONSOLE_ADDRESSES).map(([source, destination]) => ({
        source,
        destination,
        permanent: true,
      }))
    )
    expect(MOVED_CONSOLE_ADDRESSES['/system/threat-intel']).toBe('/system/vulnerability-data')
    for (const { source, destination } of redirects) {
      expect(pageExists(source), `${source} still has a page`).toBe(false)
      expect(pageExists(destination), `${destination} has no page`).toBe(true)
      expect(MOVED_CONSOLE_ADDRESSES[destination]).toBeUndefined()
    }
  })

  it('has a page behind every menu row', () => {
    for (const item of adminNav.flatMap((s) => s.items)) {
      expect(pageExists(item.url), item.url).toBe(true)
    }
  })
})

const extensionRow = (section: string, url: string) => ({
  section,
  grant: 'x',
  item: { title: 'Extra', i18nKey: 'ext.extra', url, icon: adminNav[0].items[0].icon },
})

describe('extension rows written for the old sections', () => {
  const landsIn: [old: string, now: string][] = [
    ['admin.nav.group.customers', 'admin.nav.group.customers'],
    ['admin.nav.group.scanning', 'admin.nav.group.scanning'],
    ['admin.nav.group.security', 'admin.nav.group.system'],
    ['admin.nav.group.monitoring', 'admin.nav.group.system'],
    ['admin.nav.settings.notifications', 'admin.nav.settings.common'],
    ['admin.nav.settings.signIn', 'admin.nav.settings.common'],
    ['admin.nav.settings.organizations', 'admin.nav.settings.common'],
    ['admin.nav.settings.ai', 'admin.nav.settings.common'],
    ['admin.nav.settings.general', 'admin.nav.settings.occasional'],
    ['admin.nav.settings.scanning', 'admin.nav.settings.occasional'],
  ]

  it.each(landsIn)('%s goes last in %s', (old, now) => {
    const merged = mergeConsoleNav(
      adminNav,
      [extensionRow(old, '/extra')],
      () => true,
      MOVED_CONSOLE_ADDRESSES
    )
    expect(merged.find((s) => s.i18nKey === now)!.items.at(-1)!.url).toBe('/extra')
  })

  it('refuses a row on an address that now redirects', () => {
    expect(() =>
      mergeConsoleNav(
        adminNav,
        [extensionRow('admin.nav.group.system', '/system/threat-intel')],
        () => true,
        MOVED_CONSOLE_ADDRESSES
      )
    ).toThrow('redirects')
  })
})

describe('console navigation', () => {
  it('personal security keys stay searchable but leave the sidebar sections', () => {
    const keys = visibleAdminNav({ id: 'a', email: 'a@x', name: 'A', role: 'readonly' })
      .flatMap((s) => s.items)
      .find((i) => i.url === '/security/keys')
    expect(keys?.hideInSidebar).toBe(true)
  })

  it('marks the deepest entry and knows the settings rail pages', () => {
    const visible = visibleAdminNav(owner)
    expect(activeNavUrl('/requests/sign-ups', visible)).toBe('/requests/sign-ups')
    expect(activeNavUrl('/organizations/abc', visible)).toBe('/organizations')
    expect(isSettingsRailPath('/system/email', visible)).toBe(true)
    expect(isSettingsRailPath('/scanning/platform', visible)).toBe(true)
    expect(isSettingsRailPath('/system/vulnerability-data', visible)).toBe(false)
    expect(isSettingsRailPath('/system/announcements', visible)).toBe(false)
    expect(isSettingsRailPath('/', visible)).toBe(false)
  })
})

describe('platform sensors navigation', () => {
  const urls = (role: 'readonly' | 'super_admin') =>
    visibleAdminNav({ id: 'a', email: 'a@x', name: 'A', role })
      .flatMap((s) => s.items)
      .map((i) => i.url)

  it('lists Platform sensors first under Scanning, gated by the sensors read permission', () => {
    const scanning = adminNav.find((s) => s.title === 'Scanning')!.items
    expect(scanning[0]).toMatchObject({ url: '/sensors', permission: 'platform.sensors.read' })
    expect(urls('readonly')).toContain('/sensors')
  })
})

describe('words that name a renamed page', () => {
  it('no longer say Threat intelligence is a place in the menu', () => {
    const texts = [...Object.values(en), ...Object.values(vi)] as string[]
    expect(texts.filter((s) => /(Threat intelligence|Tình báo mối đe dọa) >/.test(s))).toEqual([])
  })
})
