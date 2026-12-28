import { expect, test } from '@playwright/test'

/**
 * A refused sign-in loses no letter: the password field keeps the focus while
 * the answer is awaited, and the refused password is selected, so what the
 * person types next replaces it. The look-up of the typed address, which the
 * form sends as well, may still be on its way. One real refusal is asked for
 * and used again, so the sign-in limit of the test server is not touched.
 */

const WORDS = ['Amber', 'Horse', 'Quiet', 'River', 'Stone', 'Walnut']
let made = 0
/** Something to type, made up anew in every run. */
function madeUp(): string {
  const word = () => WORDS[Math.floor(Math.random() * WORDS.length)]
  return [word(), word(), (Date.now() % 10_000) + made++].join('-')
}
const REFUSED = madeUp()
const NEXT = madeUp()
let refusal: { status: number; headers: Record<string, string>; body: Buffer } | null = null

for (const locale of ['en', 'vi'] as const)
  for (const width of [1440, 390])
    for (const lookup of [0, 1200])
      test(
        `typing on after a refusal, ${locale}, ${width}px, address look-up ${lookup} ms late`,
        { tag: ['@auth', '@phone'] },
        async ({ page, context, baseURL }) => {
          await context.addCookies([{ name: 'locale', value: locale, url: baseURL! }])
          await page.setViewportSize({ width, height: width < 768 ? 844 : 900 })
          let sent = 0
          let lookupAnswered = false
          await page.route('**/login*', async (route) => {
            const request = route.request()
            if (request.method() !== 'POST') return route.fallback()
            if (!request.postData()?.includes(REFUSED)) {
              await new Promise((r) => setTimeout(r, lookup))
              lookupAnswered = true
              return route.continue().catch(() => {})
            }
            sent += 1
            if (!refusal) {
              const real = await route.fetch()
              refusal = { status: real.status(), headers: real.headers(), body: await real.body() }
            } else await new Promise((r) => setTimeout(r, 600))
            await route.fulfill(refusal)
          })
          await page.goto('/login')
          // What is typed before the page has taken over the form is dropped
          // (see helpers/auth.ts); this test is about typing after that.
          await page.waitForLoadState('networkidle')
          const email = page.locator('input[name="email"]')
          const password = page.locator('input[name="password"]')
          await expect(page.locator('form button[type="submit"]')).toBeEnabled()
          await email.fill('nobody@example.com')
          await password.fill(REFUSED)
          await expect(email).toHaveValue('nobody@example.com')
          await password.press('Enter')
          await page.keyboard.press('Enter')
          await page.keyboard.press('Enter')
          await expect(password).toHaveAttribute('readonly', '')
          await expect(password).toBeFocused()

          await expect(page.getByTestId('login-notice')).toBeVisible()
          await page.keyboard.type(NEXT)
          await expect(password).toHaveValue(NEXT)
          if (lookup) expect(lookupAnswered, 'typed before the look-up was answered').toBe(false)
          await expect(page.getByRole('alert').filter({ hasText: /\S/ })).toHaveCount(1)
          expect(sent, 'three presses of Enter send one request').toBe(1)
        }
      )

test(
  'what is typed before the page is live stays and is sent',
  { tag: ['@auth', '@phone'] },
  async ({ page }) => {
    // The page's own scripts wait: the form is on screen, nothing runs yet.
    let release = () => {}
    const held = new Promise<void>((resolve) => (release = resolve))
    await page.route('**/_next/static/**/*.js*', async (route) => {
      await held
      await route.continue().catch(() => {})
    })
    const sent: string[] = []
    await page.route('**/login*', async (route) => {
      const body = route.request().method() === 'POST' ? route.request().postData() : null
      if (!body?.includes(REFUSED)) return route.fallback()
      sent.push(body)
      await route.abort()
    })
    await page.goto('/login', { waitUntil: 'commit' })
    const email = page.locator('input[name="email"]')
    const password = page.locator('input[name="password"]')
    await email.fill('nobody@example.com')
    await password.fill(REFUSED)
    // Enter before the page is live: nothing is sent and nothing is lost, and
    // the button looks the same before and after.
    const button = page.locator('form button[type="submit"]')
    const look = () =>
      button.evaluate((el) => {
        const { opacity, backgroundColor, color } = getComputedStyle(el)
        const { x, y, width, height } = el.getBoundingClientRect()
        return { opacity, backgroundColor, color, x, y, width, height }
      })
    await expect(button).toBeDisabled()
    const before = await look()
    await password.press('Enter')
    await expect(password).toHaveValue(REFUSED)
    expect(sent).toEqual([])
    release()
    await expect(button).toBeEnabled()
    expect(await look()).toEqual(before)
    await page.waitForLoadState('networkidle')
    await expect(email).toHaveValue('nobody@example.com')
    await expect(password).toHaveValue(REFUSED)
    await password.press('Enter')
    await expect.poll(() => sent.length, { message: 'the password is sent once' }).toBe(1)
    expect(sent[0]).toContain('nobody@example.com')
  }
)
