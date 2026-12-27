import fs from 'node:fs'
import path from 'node:path'
import { test as base, request, type Page } from '@playwright/test'
import { test, expect } from '../fixtures/authenticated-page'
import { loginAs } from '../helpers/auth'
import { getE2EConfig } from '../helpers/env'
import { LEGACY_SETTINGS_ROUTE_REDIRECTS } from '../../src/config/legacy-routes'

/**
 * Settings reachability (Settings IA).
 *
 *   1. As the seed user (an owner or admin): /settings opens General without an
 *      extra step in the history, and every settings-rail entry opens a page
 *      with one h1, the rail, and no access-denied page.
 *   2. Every moved settings URL answers 308 to its new home, query kept.
 *   3. Cmd+K finds settings pages.
 *   On a phone, "Back to app" and "Settings" switch the open drawer between
 *   the two navigation sets in place; picking a page navigates and closes it.
 *   4. As a member or viewer (E2E_LIMITED_EMAIL / E2E_LIMITED_PASSWORD): the
 *      user menu's settings link and the user's own notifications open, and
 *      admin-only entries are not in the rail.
 */

const rail = '[data-sidebar="content"] nav'

/**
 * The pages of the account area (src/app/(account)), as URLs. They have their
 * own shell and navigation (the "Your account" bar), not the organization's
 * settings rail, so a rail entry that points into it opens that shell.
 */
function accountAreaPages(
  dir = path.resolve(__dirname, '../../src/app/(account)/account'),
  prefix = '/account'
) {
  const out = new Set<string>()
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (entry.name === '__tests__' || entry.name.startsWith('[')) continue
      for (const url of accountAreaPages(path.join(dir, entry.name), `${prefix}/${entry.name}`))
        out.add(url)
    } else if (entry.name === 'page.tsx') {
      out.add(prefix)
    }
  }
  return out
}
const accountNav = 'nav[aria-label="Your account"]'

test('every settings rail entry opens', { tag: ['@settings', '@smoke'] }, async ({ page }) => {
  await page.goto('/settings')
  await expect(page).toHaveURL(/\/settings\/general$/, { timeout: 30_000 })
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible({ timeout: 30_000 })
  // Every rail link except "Back to app" (its target is an app page). The rows
  // of closed groups are in the document too, hidden.
  const hrefs = await page
    .locator(`${rail} a`)
    .evaluateAll((as) =>
      as
        .filter((a) => !(a.textContent ?? '').includes('Back to app'))
        .map((a) => a.getAttribute('href') ?? '')
    )
  expect(hrefs.length).toBeGreaterThan(20)
  // One page load per rail entry: the budget grows with the rail instead of
  // the default 60 s, which a cold server exceeds once the rail passes ~25 entries.
  test.setTimeout(60_000 + hrefs.length * 10_000)

  const accountPages = accountAreaPages()
  for (const href of hrefs) {
    await page.goto(href)
    // An entry that opens the account area shows that area's own navigation
    // (its current page marked), every other entry shows the settings rail.
    const nav = accountPages.has(href.split('?')[0]) ? accountNav : rail
    await expect(page.locator(nav), href).toBeVisible({ timeout: 30_000 })
    await expect(page.locator('h1'), href).toHaveCount(1)
    await expect(page.locator('[data-route-denied]'), href).toHaveCount(0)
    await expect(page.locator(`${nav} a[aria-current="page"]`), href).toHaveCount(1)
  }
})

for (const vp of [
  { name: 'desktop', width: 1440, height: 900 },
  { name: 'tablet', width: 820, height: 1180 },
  { name: 'phone', width: 390, height: 844 },
]) {
  test(
    `/settings opens the first page; Back returns to the app page (${vp.name})`,
    { tag: ['@settings', '@phone', '@smoke'] },
    async ({ page }) => {
      await page.setViewportSize({ width: vp.width, height: vp.height })
      await page.goto('/findings')
      await expect(page.locator('h1')).toHaveCount(1, { timeout: 30_000 })
      await openUserMenuItem(page, /^Settings( of .+)?$/)
      await expect(page).toHaveURL(/\/settings\/general$/, { timeout: 30_000 })
      await expect(page.locator('h1')).toHaveCount(1)
      const menu = page.getByTestId('settings-menu-button')
      if (vp.name === 'desktop') {
        await expect(menu).toHaveCount(0)
      } else {
        await menu.click()
        // The same panel by its name: only the phone's carries data-mobile.
        const panel = page.getByRole('dialog', { name: 'Navigation' })
        await expect(panel.getByRole('button', { name: /^Integrations/ })).toBeVisible()
        await page.keyboard.press('Escape')
        await page.keyboard.press('Escape')
      }
      await page.goBack()
      await expect(page).toHaveURL(/\/findings/)
    }
  )
}

for (const collapsed of [false, true]) {
  test(
    `Back to app returns to the last app page (sidebar ${collapsed ? 'collapsed' : 'expanded'})`,
    { tag: ['@settings', '@smoke'] },
    async ({ page, context, e2eConfig }) => {
      // The sidebar reads its state from this cookie on the server.
      await context.addCookies([
        { name: 'sidebar_state', value: String(!collapsed), url: e2eConfig.baseURL },
      ])
      await page.goto('/findings')
      await expect(page.locator('h1')).toHaveCount(1, { timeout: 30_000 })
      await page.goto('/settings/members')
      await expect(page.locator(rail)).toBeVisible({ timeout: 30_000 })
      const back = page.locator(rail).getByRole('link', { name: 'Back to app' })
      if (collapsed) {
        // Collapsed: icon only, with its label as a tooltip.
        await back.hover()
        await expect(page.getByRole('tooltip', { name: 'Back to app' })).toBeVisible()
      }
      await back.click()
      await expect(page).toHaveURL(/\/findings$/)
      // Keyboard: focus it and press Enter.
      await page.goto('/settings/members')
      await page.locator(rail).getByRole('link', { name: 'Back to app' }).focus()
      await page.keyboard.press('Enter')
      await expect(page).toHaveURL(/\/findings$/)
    }
  )
}

// Nine groups, one open at a time, the long ones with sub-headings (Findings
// and assets: Risk and threats, Assets; Tools and sensors: Detection content,
// Freshness and keys), under Back to app. Desktop rail and phone sheet.
for (const vp of [
  { name: 'desktop', width: 1440, height: 900 },
  { name: 'phone', width: 390, height: 844 },
]) {
  test(
    `the rail opens one of its nine groups at a time (${vp.name})`,
    { tag: ['@settings', '@smoke'] },
    async ({ page }) => {
      await page.setViewportSize({ width: vp.width, height: vp.height })
      await page.goto('/settings/members')
      if (vp.name === 'phone') {
        await page.getByRole('button', { name: 'Open sidebar' }).first().click()
      }
      const nav = page.locator(rail)
      await expect(nav).toBeVisible({ timeout: 30_000 })
      await expect(
        nav
          .getByRole('link', { name: 'Back to app' })
          .or(nav.getByRole('button', { name: 'Back to app' }))
      ).toBeVisible()
      const groups = nav.locator('button[aria-expanded]')
      await expect(groups).toHaveCount(9)
      // The group of the current page is the open one.
      const open = nav.locator('button[aria-expanded="true"]')
      await expect(open).toHaveText(/^People and access/)
      await expect(nav.getByRole('link', { name: 'Members', exact: true })).toBeVisible()
      for (const [label, subs, rows] of [
        ['Findings and assets', ['Risk and threats', 'Assets'], ['SLA policies', 'Risk scoring']],
        [
          'Tools and sensors',
          ['Detection content', 'Freshness and keys'],
          ['Content catalog', 'Scanner templates', 'Detection rules', 'Wordlists'],
        ],
      ] as const) {
        await nav.getByRole('button', { name: new RegExp(`^${label}`) }).click()
        await expect(open).toHaveText(new RegExp(`^${label}`))
        await expect(open).toBeInViewport()
        for (const sub of subs) {
          await expect(
            nav.locator('span.text-xs').getByText(sub, { exact: true }),
            sub
          ).toBeVisible()
        }
        for (const name of rows) {
          await expect(nav.getByRole('link', { name, exact: true }), name).toBeVisible()
        }
      }
      // Nothing scrolls sideways.
      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth
      )
      expect(overflow).toBeLessThanOrEqual(0)
    }
  )
}

test(
  'on a phone, Back to app and Settings switch the drawer in place (390x844)',
  { tag: ['@settings', '@shell', '@phone', '@smoke'] },
  async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    await page.goto('/settings/members')
    await page.locator('[data-sidebar="trigger"]').first().click()
    const drawer = page.locator('[data-mobile="true"]')
    await expect(drawer.locator('[data-nav-view="settings"]')).toBeVisible({ timeout: 45_000 })

    // Back to app: the drawer stays open on the app navigation, the page stays.
    await drawer.getByRole('button', { name: 'Back to app' }).click()
    await expect(drawer.locator('[data-nav-view="app"]')).toBeVisible()
    await expect(drawer).toBeVisible()
    await expect(page).toHaveURL(/\/settings\/members$/)
    // Focus moved into the new set, inside the drawer.
    expect(
      await drawer.evaluate((d) =>
        d.querySelector('[data-nav-view]')!.contains(document.activeElement)
      )
    ).toBe(true)

    // Settings: back to the settings rail, still open.
    await drawer.getByRole('button', { name: 'Settings', exact: true }).click()
    await expect(drawer.locator('[data-nav-view="settings"]')).toBeVisible()
    await expect(drawer.getByRole('button', { name: 'Back to app' })).toBeFocused()

    // Picking a page navigates and closes the drawer.
    await drawer.getByRole('button', { name: 'Back to app' }).click()
    await drawer.getByRole('link', { name: 'Findings', exact: true }).first().click()
    await expect(page).toHaveURL(/\/findings/)
    await expect(drawer).toBeHidden()
  }
)

test(
  'moved settings URLs answer 308 with the query kept',
  { tag: ['@settings', '@smoke'] },
  async ({ e2eConfig }) => {
    const ctx = await request.newContext({ baseURL: e2eConfig.baseURL })
    for (const r of LEGACY_SETTINGS_ROUTE_REDIRECTS) {
      const from = r.source.replace('/:path*', '')
      const q = new URLSearchParams({ e2e: '1' })
      for (const h of r.has ?? []) q.set(h.key, h.value ?? 'x')
      const res = await ctx.get(`${from}?${q}`, { maxRedirects: 0 })
      expect(res.status(), from).toBe(308)
      const location = res.headers()['location'] ?? ''
      expect(location, from).toContain('e2e=1')
      expect(location.split('?')[0], from).toBe(r.destination.replace('/:path*', '').split('?')[0])
    }
    await ctx.dispose()
  }
)

test('Cmd+K finds settings pages', { tag: ['@settings', '@smoke'] }, async ({ page }) => {
  await page.goto('/')
  // The shortcut listener is attached after hydration: wait until the header's
  // search button is interactive, and retry the key press until the palette
  // opens rather than pressing once into a page that is not ready yet.
  await expect(page.getByRole('button', { name: /^Search/ })).toBeEnabled({ timeout: 30_000 })
  const input = page.getByPlaceholder('Search pages, findings, assets… or type > for commands')
  for (const [query, label] of [
    ['api keys', 'API keys'],
    ['audit', 'Audit log'],
    ['members', 'Members'],
  ]) {
    await expect(async () => {
      await page.keyboard.press('Control+k')
      await expect(input).toBeVisible({ timeout: 2_000 })
    }).toPass({ timeout: 20_000 })
    await input.fill(query)
    await expect(page.locator('[cmdk-item]').first(), query).toContainText(label)
    await page.keyboard.press('Escape')
    await expect(input).toBeHidden()
  }
})

// The user menu ignores a click on its button for a moment after it closes
// (under 100ms: after Escape, or after a menu item navigates), so the open
// is retried instead of clicked once.
async function openUserMenuItem(page: Page, name: string | RegExp) {
  await expect(async () => {
    // A try that opened the menu but missed its item leaves it open, and an
    // open sheet hides the button from the accessibility tree.
    const button = page.getByRole('button', { name: 'Open user menu' })
    if (!(await button.isVisible())) await page.keyboard.press('Escape')
    await button.click({ timeout: 2_000 })
    // On a phone the menu is a bottom sheet, whose rows are links, not menu items.
    await page
      .getByRole('menuitem', { name })
      .or(page.locator('[data-slot="action-sheet-row"]').filter({ hasText: name }))
      .click({ timeout: 2_000 })
  }).toPass({ timeout: 20_000 })
}

base(
  'a member opens their own settings and sees no admin entries',
  { tag: ['@settings', '@smoke'] },
  async ({ page }) => {
    const cfg = getE2EConfig()
    const email = process.env.E2E_LIMITED_EMAIL
    const password = process.env.E2E_LIMITED_PASSWORD
    base.skip(!cfg.ok || !email || !password, 'Set E2E_LIMITED_EMAIL / E2E_LIMITED_PASSWORD')
    if (!cfg.ok) return

    await loginAs(page, { ...cfg.config, userEmail: email!, userPassword: password! })

    // The person's pages in this organization are "You in this organization" in its settings.
    await page.goto('/settings/me/notifications')
    await expect(page).toHaveURL(/\/settings\/me\/notifications/)
    await expect(page.getByRole('heading', { level: 1, name: 'Notifications' })).toBeVisible()
    await expect(page.locator('[data-route-denied]')).toHaveCount(0)

    await openUserMenuItem(page, /^Settings( of .+)?$/)
    await expect(page).toHaveURL(/\/settings\/me$/)
    await expect(page.locator('[data-route-denied]')).toHaveCount(0)
    // Owner/admin-only entries are hidden, not shown and refused.
    for (const adminOnly of ['/settings/general', '/settings/modules']) {
      await expect(page.locator(`${rail} a[href="${adminOnly}"]`), adminOnly).toHaveCount(0)
    }
  }
)
