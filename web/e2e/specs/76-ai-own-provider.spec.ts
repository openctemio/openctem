import type { Page } from '@playwright/test'
import { test, expect } from '../fixtures/authenticated-page'
import { checkAt, open } from '../helpers/page-anatomy'
import { measureScrollEnd } from '../helpers/scroll-end'

/**
 * Settings > AI with "Own provider" chosen: the form that 31-page-rhythm does not
 * see, because an organization starts without it. Nothing is saved, and the
 * connection test is answered here, so no provider is called.
 * Spec: server/docs/specs/ai-model-field.md.
 */

const TEST_URL = '**/api/v1/organization/settings/ai/test'

async function ownProvider(page: Page) {
  expect(await open(page, '/settings/ai')).toBe(true)
  await page.getByRole('radio', { name: /^Own provider/ }).click()
  const provider = page.getByRole('combobox', { name: 'Provider', exact: true })
  await provider.click()
  await page.getByRole('option', { name: /OpenAI-compatible/ }).click()
  // The list gives the focus back when it has closed; only then is the form at rest.
  await expect(provider).toBeFocused()
  await expect(page.getByLabel('Base URL')).toBeVisible()
}

test('page anatomy of the own provider form', { tag: ['@settings'] }, async ({ page }) => {
  await ownProvider(page)
  for (const width of [1440, 390])
    await checkAt(page, '/settings/ai', width, [], { rowMix: true, scrollEnd: true })
})

test(
  'the phone save bar takes its own height at the end of the page, no more',
  { tag: ['@settings'] },
  async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    await ownProvider(page)
    const bar = page.locator('[data-slot="settings-save-bar"]')
    await expect(bar).toBeVisible()
    const end = async () => {
      await page.evaluate(() => {
        const main = document.querySelector('main#content')!
        main.scrollTo(0, main.scrollHeight)
      })
      return measureScrollEnd(page)
    }
    const m = await end()
    expect(m.covered).toBe(Math.round((await bar.boundingBox())!.height))
    expect(Math.abs(m.excess)).toBeLessThanOrEqual(1)
    // Neither the bar nor a closed disclosure is a way out of the check: an empty
    // band still counts, also where hidden content has its boxes.
    await page.evaluate(() => {
      const closed = document.createElement('details')
      closed.innerHTML = '<summary></summary><div style="height:300px">not shown</div>'
      document.querySelector('main#content > :last-child')!.append(closed)
      const band = document.createElement('div')
      band.style.height = '40px'
      document.querySelector('main#content > :last-child')!.append(band)
    })
    expect((await end()).excess).toBeGreaterThanOrEqual(40)
  }
)

for (const by of ['mouse', 'finger'] as const) {
  test(
    `a press counts when it leaves an empty field: ${by}`,
    { tag: ['@settings'] },
    async ({ page }) => {
      let asked = 0
      await page.route(TEST_URL, (route) => {
        asked++
        return route.fulfill({ json: { ok: false, code: 'invalid_url', models: [] } })
      })
      await page.setViewportSize({ width: 390, height: 844 })
      await ownProvider(page)
      const button = page.getByRole('button', { name: 'Test connection' })
      await page.getByLabel('Base URL').focus()
      await button.scrollIntoViewIfNeeded()
      const box = (await button.boundingBox())!
      // Near the upper edge: a line above it moves the button from under this point.
      const at = { x: box.x + box.width / 2, y: box.y + 4 }
      const missing = page.getByText('Enter the base URL.')
      await expect(missing).toBeHidden()
      // What the page says at the moment the click arrives.
      await page.evaluate(() => {
        document.addEventListener(
          'click',
          () => {
            document.body.dataset.early = String(
              document.body.innerText.includes('Enter the base URL.')
            )
          },
          { capture: true, once: true }
        )
      })
      if (by === 'mouse') {
        await page.mouse.move(at.x, at.y)
        await page.mouse.down()
        await page.waitForTimeout(200)
        await expect(missing).toBeHidden()
        await page.mouse.up()
      } else {
        const cdp = await page.context().newCDPSession(page)
        await cdp.send('Emulation.setTouchEmulationEnabled', { enabled: true })
        await cdp.send('Input.dispatchTouchEvent', { type: 'touchStart', touchPoints: [at] })
        await cdp.send('Input.dispatchTouchEvent', { type: 'touchEnd', touchPoints: [] })
      }
      await expect.poll(() => asked).toBe(1)
      await expect(page.locator('body'), 'the line waits for the click').toHaveAttribute(
        'data-early',
        'false'
      )
      await expect(missing).toBeVisible()
    }
  )
}
