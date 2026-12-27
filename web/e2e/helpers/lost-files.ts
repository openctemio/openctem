import { expect, type Browser, type BrowserContextOptions, type Page } from '@playwright/test'

/**
 * What a person sees when a file of the page is lost
 * (server/docs/specs/lost-page-files.md).
 */
export type Loss = 'gone' | 'never'
const FILES = '**/_next/static/**/*.js*'
const nameOf = (url: string) => new URL(url).pathname

/** The files a page loads, and that it works with all of them. */
export async function filesOf(page: Page, path: string, ready: (page: Page) => Promise<void>) {
  const seen = new Set<string>()
  page.on('request', (r) => {
    if (r.url().includes('/_next/static/') && nameOf(r.url()).endsWith('.js'))
      seen.add(nameOf(r.url()))
  })
  await page.goto(path)
  await ready(page)
  return [...seen]
}

/**
 * Every sixth file, a few minutes less for each run. LOST_FILES=all tries every
 * one: the nightly run does, and do it when the guard, the framework or the root layout changes.
 */
export const sample = (files: string[]) =>
  process.env.LOST_FILES === 'all' ? files : files.filter((_, i) => i % 6 === 0)

/** Each file lost in turn: the page works, or says that it did not load completely. */
export async function everyLoss(
  browser: Browser,
  options: BrowserContextOptions,
  path: string,
  files: string[],
  how: Loss,
  works: string
) {
  const stuck: string[] = []
  const left = [...files]
  const one = async (file: string) => {
    const context = await browser.newContext(options)
    const page = await context.newPage()
    let loads = 0
    page.on('request', (r) => {
      if (r.isNavigationRequest() && r.frame() === page.mainFrame()) loads++
    })
    await page.route(FILES, (route) => {
      if (nameOf(route.request().url()) !== file) return route.continue()
      return how === 'gone' ? route.fulfill({ status: 404, body: '' }) : undefined
    })
    await page.goto(path, { waitUntil: 'commit' })
    const end = page.locator(`${works}, [data-slot="page-files-lost"]`).first()
    const ended = await end.waitFor({ timeout: 30_000 }).then(
      () => true,
      () => false
    )
    if (!ended || loads > 2) stuck.push(`${file}: ${ended ? `${loads} loads` : 'no end'}`)
    await context.close()
  }
  await Promise.all(
    Array.from({ length: 4 }, async () => {
      for (let file = left.shift(); file; file = left.shift()) await one(file)
    })
  )
  expect(stuck).toEqual([])
}
