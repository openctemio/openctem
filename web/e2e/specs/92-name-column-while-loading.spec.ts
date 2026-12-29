import { test, expect } from '../fixtures/authenticated-page'
import { needsSeeded } from '../helpers/seed'

/**
 * A name can be read from the first frame on: while the rows of a table load,
 * its Name column has a readable width, not only its padding. The reading is
 * held back here, because a large organization waits longer for it. Not
 * at phone width: these lists have no columns there.
 */
const ROUTES = ['/assets/attention/no-owner', '/assets/attention/unscanned']
const LONG = `${'a-very-long-name-'.repeat(8)}end.example.com`

for (const route of ROUTES) {
  for (const width of [1440, 768]) {
    test(
      `names are readable while ${route} loads at ${width}`,
      { tag: ['@assets'] },
      async ({ page }) => {
        await page.setViewportSize({ width, height: 900 })
        let release = () => {}
        const held = new Promise<void>((done) => (release = done))
        // The list alone: its counts ask for one row.
        await page.route(/\/api\/v1\/assets\?(?!.*per_page=1(&|$))/, async (r) => {
          await held
          const res = await r.fetch()
          const body = await res.json()
          if (body.data?.[0]) body.data[0].name = LONG
          await r.fulfill({ response: res, json: body })
        })
        await page.goto(route)
        const name = page.locator('main table thead th[data-column-id="name"]').first()
        const nameWidth = async () => (await name.boundingBox())?.width ?? 0
        await expect(name).toBeVisible({ timeout: 30_000 })
        expect(await nameWidth(), 'while the rows load').toBeGreaterThanOrEqual(160)
        release()
        const cell = page.getByTestId('asset-name-cell').first()
        const seeded = await cell
          .waitFor({ state: 'visible', timeout: 30_000 })
          .then(() => true)
          .catch(() => false)
        needsSeeded(seeded, `assets on ${route}`)
        expect(await nameWidth(), 'with its rows').toBeGreaterThanOrEqual(160)
        expect((await cell.boundingBox())!.width, 'the first name').toBeGreaterThanOrEqual(100)
      }
    )
  }
}
