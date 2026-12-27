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

  // The guard runs what it fetched with the page's nonce. Markup that got into
  // the page has no nonce, so the policy refuses its script and it stays refused.
  signedOut('a script tag put into the page never runs', async ({ page, baseURL }) => {
    const code = (n: number) => `window.__injected = (window.__injected || []).concat(${n})`
    const tags = [
      '/injected/1?x=/_next/static/a.js',
      'https://injected.example.com/_next/static/2.js',
      '/_next/static/../../injected/3',
      '/_next/static/chunks/injected-4.js',
    ]
    const asked: string[] = []
    const answer = (n: number) => ({
      contentType: 'application/javascript',
      headers: { 'access-control-allow-origin': '*' },
      body: code(n),
    })
    await page.route(/injected/, (route) => {
      asked.push(route.request().url())
      return route.fulfill(answer(tags.length))
    })
    await page.route(`${baseURL}/login`, async (route) => {
      const response = await route.fetch()
      const html = await response.text()
      const put = tags.map((src) => `<script src="${src}"></script>`).join('')
      // Within the body, before the page's own scripts, as unescaped text would be.
      const body = html.replace(/<body[^>]*>/, (open) => open + put)
      expect(body).toContain(put)
      return route.fulfill({ response, body })
    })
    await page.addInitScript(() => {
      const w = window as Window & { __refused?: string[] }
      w.__refused = []
      document.addEventListener('securitypolicyviolation', (e) => w.__refused!.push(e.blockedURI))
    })
    await page.goto('/login')
    await expect(page.locator('html[data-page-started]')).toBeAttached({ timeout: 30_000 })
    // Longer than a late file waits for its second fetch.
    await page.waitForTimeout(8000)
    const seen = await page.evaluate(() => {
      const w = window as Window & { __refused?: string[]; __injected?: number[] }
      return { refused: w.__refused!.length, ran: w.__injected ?? [] }
    })
    expect(seen.ran, 'scripts that ran').toEqual([])
    expect(asked, 'files asked for').toEqual([])
    expect(seen.refused, 'the policy refused each tag').toBeGreaterThanOrEqual(tags.length)
    await expect(page.locator(LOST)).toHaveCount(0)
  })

  // Which scripts the guard may run: those that carry the page's nonce.
  signedOut(
    'every script in the page carries the nonce, parts added later do not',
    async ({ page }) => {
      await page.addInitScript(() => {
        const w = window as Window & { __scripts?: { src: string; nonce: string }[] }
        w.__scripts = []
        new MutationObserver((records) => {
          for (const node of records.flatMap((r) => [...r.addedNodes]))
            if (node instanceof HTMLScriptElement)
              w.__scripts!.push({
                src: node.getAttribute('src') ?? '',
                nonce: node.nonce ?? '',
              })
        }).observe(document, { childList: true, subtree: true })
      })
      const html = await (await page.goto('/login'))!.text()
      await expect(page.locator('html[data-page-started]')).toBeAttached({ timeout: 30_000 })
      // The browser's own parser reads the page as the server wrote it; nothing in it runs.
      const written = await page.evaluate(
        (text) =>
          [...new DOMParser().parseFromString(text, 'text/html').scripts].map((s) => s.nonce),
        html
      )
      const nonce = written[0]
      expect(nonce).toBeTruthy()
      expect(written.length).toBeGreaterThan(10)
      expect(written.filter((n) => n !== nonce)).toEqual([])
      // The guard as this build serves it: whole, and nothing in it that makes
      // the browser read the rest of it otherwise.
      const guard = await page.evaluate(
        (text) =>
          [...new DOMParser().parseFromString(text, 'text/html').scripts]
            .map((s) => s.textContent ?? '')
            .find((code) => code.includes('__ocPageStarted')),
        html
      )
      expect(guard).toMatch(/"button":"[^"]+"\}\)$/)
      expect(guard).not.toMatch(/<!--|<\/?script/i)
      // The bundler adds parts on demand without a nonce ('strict-dynamic' lets
      // them run). When this list gets empty, the guard may repair them as well.
      const scripts = await page.evaluate(
        () => (window as Window & { __scripts?: { src: string; nonce: string }[] }).__scripts!
      )
      const without = scripts.filter((s) => s.nonce !== nonce)
      expect(without.length).toBeGreaterThan(0)
      expect(without.filter((s) => !s.src.startsWith('/_next/static/'))).toEqual([])
    }
  )

  signedOut('says it in Vietnamese', async ({ page, context, baseURL }) => {
    await context.addCookies([{ name: 'locale', value: 'vi', url: baseURL! }])
    await page.route('**/_next/static/**/*.js*', (route) => route.abort())
    await page.goto('/login', { waitUntil: 'commit' })
    await expect(page.locator(LOST)).toContainText('Trang này chưa tải xong.', { timeout: 20_000 })
  })
})
