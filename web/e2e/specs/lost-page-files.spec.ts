import { test, expect } from '../fixtures/authenticated-page'
import { test as signedOut } from '@playwright/test'
import { everyLoss, filesOf, sample } from '../helpers/lost-files'

/** A page whose files got lost repairs itself or says so (server/docs/specs/lost-page-files.md). */

const LOST = '[data-slot="page-files-lost"]'
const TITLE = 'main h1'

test.describe('Lost files of a page', { tag: '@shell' }, () => {
  for (const how of ['gone', 'never'] as const)
    test(`Scans, each file ${how}: a working page or the message`, async ({
      page,
      browser,
      workerStorageState,
      baseURL,
    }) => {
      test.setTimeout(900_000)
      const files = await filesOf(page, '/scans', (p) => expect(p.locator(TITLE)).toBeVisible())
      expect(files.length).toBeGreaterThan(20)
      await everyLoss(
        browser,
        { storageState: workerStorageState, baseURL },
        '/scans',
        sample(files),
        how,
        TITLE
      )
    })

  test('a file that fails once is fetched again, without a reload', async ({ page }) => {
    const files = await filesOf(page, '/scans', (p) => expect(p.locator(TITLE)).toBeVisible())
    let loads = 0
    page.on('request', (r) => {
      if (r.isNavigationRequest() && r.frame() === page.mainFrame()) loads++
    })
    const failed = new Set<string>()
    await page.route('**/_next/static/**/*.js*', (route) => {
      const file = new URL(route.request().url()).pathname
      if (failed.has(file) || files.indexOf(file) % 7) return route.continue()
      failed.add(file)
      return route.abort('connectionreset')
    })
    await page.goto('/scans')
    await expect(page.locator(TITLE)).toBeVisible({ timeout: 20_000 })
    expect(failed.size).toBeGreaterThan(3)
    expect(loads).toBe(1)
    await expect(page.locator(LOST)).toHaveCount(0)
  })

  test('a slow line: no message and no reload while files arrive', async ({ page }) => {
    test.setTimeout(180_000)
    let loads = 0
    page.on('request', (r) => {
      if (r.isNavigationRequest() && r.frame() === page.mainFrame()) loads++
    })
    // One file every 700ms: longer in all than any wait of the guard.
    let next = Date.now()
    await page.route('**/_next/static/**/*.js*', async (route) => {
      next = Math.max(next, Date.now()) + 700
      await new Promise((go) => setTimeout(go, next - Date.now()))
      await route.continue()
    })
    await page.addInitScript(() => {
      new MutationObserver(() => {
        if (document.querySelector('[data-slot="page-files-lost"]'))
          sessionStorage.setItem('message-seen', '1')
      }).observe(document, { childList: true, subtree: true })
    })
    const start = Date.now()
    await page.goto('/scans', { waitUntil: 'commit' })
    await expect(page.locator(TITLE)).toBeVisible({ timeout: 120_000 })
    expect(Date.now() - start).toBeGreaterThan(15_000)
    expect(loads).toBe(1)
    expect(await page.evaluate(() => sessionStorage.getItem('message-seen'))).toBeNull()
  })

  test('an upgrade: the old files are gone, the reload lands on the new ones', async ({ page }) => {
    let upgraded = false
    page.on('request', (r) => {
      if (r.isNavigationRequest() && r.frame() === page.mainFrame() && loads++) upgraded = true
    })
    let loads = 0
    await page.route('**/_next/static/**/*.js*', (route) =>
      upgraded ? route.continue() : route.fulfill({ status: 404, body: '' })
    )
    await page.goto('/scans', { waitUntil: 'commit' })
    await expect(page.locator(TITLE)).toBeVisible({ timeout: 30_000 })
    expect(loads).toBe(2)
    await expect(page.locator(LOST)).toHaveCount(0)
  })
})

signedOut.describe('Lost files of the sign-in page', { tag: '@auth' }, () => {
  signedOut.use({ storageState: { cookies: [], origins: [] } })

  signedOut('each file gone: a working page or the message', async ({ page, browser, baseURL }) => {
    signedOut.setTimeout(600_000)
    const files = await filesOf(page, '/login', (p) =>
      expect(p.locator('input[type="email"]')).toBeVisible()
    )
    await everyLoss(
      browser,
      { baseURL },
      '/login',
      sample(files),
      'gone',
      'html[data-page-started]'
    )
  })

  signedOut('typed text stays: the message, no reload', async ({ page }) => {
    let loads = 0
    page.on('request', (r) => {
      if (r.isNavigationRequest() && r.frame() === page.mainFrame()) loads++
    })
    await page.route('**/_next/static/**/*.js*', () => undefined)
    await page.goto('/login', { waitUntil: 'commit' })
    const email = page.locator('input[type="email"]')
    await email.fill('someone@example.com')
    await expect(page.locator(LOST)).toBeVisible({ timeout: 20_000 })
    await expect(email).toHaveValue('someone@example.com')
    expect(loads).toBe(1)
  })

  signedOut('says it in Vietnamese', async ({ page, context, baseURL }) => {
    await context.addCookies([{ name: 'locale', value: 'vi', url: baseURL! }])
    await page.route('**/_next/static/**/*.js*', (route) => route.abort())
    await page.goto('/login', { waitUntil: 'commit' })
    await expect(page.locator(LOST)).toContainText('Trang này chưa tải xong.', { timeout: 20_000 })
  })
})
