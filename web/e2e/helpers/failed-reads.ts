import type { Page } from '@playwright/test'

/**
 * What a page says while every read of its data answers 500
 * (server/docs/specs/read-error-is-not-empty.md).
 */

/** What the shell needs to draw a page at all: who is here, and what they may do. */
const SHELL =
  /^\/api\/v1\/(me\/(bootstrap|permissions|modules|tenants|preferences)|me$|users\/me$|auth\/|version|admin\/web-version|platform\/config)/

/** Every read of the page's data fails from here on. */
export async function failReads(page: Page) {
  await page.route('**/api/v1/**', (route) => {
    const request = route.request()
    if (request.method() !== 'GET' || SHELL.test(new URL(request.url()).pathname))
      return route.fallback()
    return route.fulfill({
      status: 500,
      contentType: 'application/json',
      body: '{"code":"INTERNAL_ERROR","message":"Internal server error"}',
    })
  })
}

async function settled(page: Page) {
  await page.waitForLoadState('networkidle', { timeout: 10_000 }).catch(() => {})
}

/** Looks three times: a failed read is tried again, and the page draws its loading state meanwhile. */
async function claimed(page: Page): Promise<string[]> {
  const out = new Set<string>()
  for (let look = 0; look < 3; look++) {
    await page.waitForTimeout(400)
    for (const c of await claims(page)) out.add(c)
  }
  return [...out]
}

/**
 * The claims on screen that only an answer could back: an empty state (with or
 * without a tick), and a count of 0.
 */
function claims(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const seen = (e: Element) =>
      e.checkVisibility({ visibilityProperty: true, opacityProperty: true }) &&
      e.getBoundingClientRect().width > 1
    const text = (e: Element) => (e.textContent ?? '').replace(/\s+/g, ' ').trim().slice(0, 100)
    const main = document.querySelector('main')
    if (!main) return ['no page content']
    const none = '[data-slot="empty-state"], [data-testid$="first-run"]'
    const out = [...main.querySelectorAll(none)].filter(seen).map((e) => `empty state "${text(e)}"`)
    const nodes = document.createTreeWalker(main, NodeFilter.SHOW_TEXT)
    for (let n = nodes.nextNode(); n; n = nodes.nextNode()) {
      const said = (n.textContent ?? '').trim()
      const at = n.parentElement
      if (at && /^0( ?%|\.0.*| \D.*)?$/.test(said) && seen(at))
        out.push(`"${said}" in "${text(at.parentElement?.parentElement ?? at)}"`)
    }
    return [...new Set(out)]
  })
}

/** Opens a page, then each of its tabs, and gives what they claim. */
export async function claimsOnEveryTab(page: Page, path: string): Promise<string[]> {
  await page.goto(path)
  await page.locator('main').first().waitFor({ timeout: 45_000 })
  await settled(page)
  const at = new URL(page.url()).pathname
  // It only forwards: checked under the page it lands on.
  if (at !== path.split('?')[0]) return []
  const out = (await claimed(page)).map((c) => `${path}: ${c}`)
  const tabs = page.locator('main [role="tab"]:visible')
  for (let i = 0; i < (await tabs.count()); i++) {
    const tab = tabs.nth(i)
    if ((await tab.getAttribute('aria-selected')) === 'true') continue
    // A tab that is a page of its own has its own test.
    const href = await tab.getAttribute('href')
    if (href && new URL(href, page.url()).pathname !== at) continue
    const name = (await tab.innerText()).replace(/\s+/g, ' ')
    await tab.click()
    await settled(page)
    out.push(...(await claimed(page)).map((c) => `${path}, tab ${name}: ${c}`))
  }
  return [...new Set(out)]
}
