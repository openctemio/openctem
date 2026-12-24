import { createHash } from 'crypto'
import { test, expect } from '../fixtures/authenticated-page'
import type { APIRequestContext, Page, TestInfo } from '@playwright/test'

/**
 * Sensor drawer, Tool settings tab: expanding a tool on a phone used to
 * scroll the drawer frame itself (overflow hidden, scrollable by script)
 * through `scrollIntoView`, which left a blank band under the body and cut
 * the expanded tool off with no way to scroll to the rest.
 *
 * At a phone and a desktop size it opens a sensor's Tool settings, expands
 * its tool and checks that the drawer frame has not scrolled, that the body
 * reaches the bottom of the frame, and that the body can be scrolled to the
 * end of the expanded tool.
 *
 * Each test creates its own sensor, reports a tool with more options than a
 * phone shows at once, and deletes the sensor after. The organization must
 * allow API keys for sensors (the CI seed does).
 */

const SIZES = [
  { name: 'phone', width: 390, height: 844 },
  { name: 'desktop', width: 1280, height: 900 },
]

const OPTIONS = 14

async function shot(page: Page, info: TestInfo, name: string) {
  await info.attach(name, { body: await page.screenshot(), contentType: 'image/png' })
}

/** A same-origin API call as the signed-in person. */
async function api(page: Page, method: string, path: string, body?: unknown) {
  return page.evaluate(
    async ({ method, path, body }) => {
      const csrf = document.cookie.match(/(?:^|; )csrf_token=([^;]+)/)?.[1] ?? ''
      const res = await fetch(path, {
        method,
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': decodeURIComponent(csrf) },
        body: body === undefined ? undefined : JSON.stringify(body),
      })
      return { status: res.status, text: await res.text() }
    },
    { method, path, body }
  )
}

/** What a sensor sends about itself: nuclei, with OPTIONS settings. */
function manifest() {
  const properties = Object.fromEntries(
    Array.from({ length: OPTIONS }, (_, i) => [
      `option_${String(i + 1).padStart(2, '0')}`,
      { type: 'integer', minimum: 1, maximum: 500, default: 10, description: 'An e2e option.' },
    ])
  )
  const descriptor = {
    apiVersion: 'openctem.io/tool/v1',
    name: 'nuclei',
    version: '1.0.0',
    config: {
      'x-octm-schema-version': 1,
      type: 'object',
      additionalProperties: false,
      properties,
    },
  }
  const digest = createHash('sha256').update(JSON.stringify(descriptor)).digest('hex')
  return {
    schema: 1,
    tools: [
      {
        name: 'nuclei',
        kind: 'scanner',
        installed: true,
        contract: {
          api_version: 'openctem.io/tool/v1',
          digest: `sha256:${digest}`,
          version: '1.0.0',
          class: 'target-scan',
          tier: 'T0',
          produces: ['finding:vulnerability'],
          descriptor,
        },
      },
    ],
  }
}

async function createSensor(
  page: Page,
  request: APIRequestContext,
  apiBaseURL: string,
  name: string
) {
  const created = await api(page, 'POST', '/api/v1/sensors', {
    name,
    type: 'worker',
    execution_mode: 'daemon',
    tools: ['nuclei'],
    capabilities: ['vulnerability'],
  })
  expect(created.status, `create the sensor: ${created.text.slice(0, 300)}`).toBe(201)
  const { api_key: key, sensor } = JSON.parse(created.text) as {
    api_key: string
    sensor: { id: string }
  }
  const reported = await request.put(`${apiBaseURL}/api/v2/sensor/manifest`, {
    headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
    data: JSON.stringify(manifest()),
  })
  return { id: sensor.id, reported }
}

for (const size of SIZES) {
  test(
    `expanded tool settings stay fully reachable (${size.name})`,
    { tag: ['@sensors'] },
    async ({ page, playwright, e2eConfig }, info) => {
      await page.setViewportSize({ width: size.width, height: size.height })
      await page.goto('/sensors')
      const name = `e2e-tool-settings-${size.name}-${Date.now()}`
      // A sensor has its key only: none of the page's cookies.
      const request = await playwright.request.newContext()
      const { id, reported } = await createSensor(page, request, e2eConfig.apiBaseURL, name)
      try {
        expect(reported.status(), await reported.text()).toBe(200)
        await page.reload()
        await page.getByText(name, { exact: true }).locator('visible=true').first().click()
        const sheet = page.locator('[data-slot="detail-sheet"]')
        await expect(sheet).toBeVisible()
        // On a narrow sheet the tabs that do not fit are in the strip's More menu.
        const label = /tool settings/i
        const tab = sheet.getByRole('tab', { name: label })
        const more = sheet.locator('[data-slot="tabs-more"]')
        await expect(tab.or(more).first()).toBeVisible()
        if (await tab.isVisible()) {
          await tab.click()
        } else {
          await more.click()
          await page.getByRole('menuitem', { name: label }).click()
        }
        const tool = sheet.locator('[data-tool="nuclei"]').first()
        await expect(tool).toBeVisible({ timeout: 15_000 })
        await tool.getByRole('button').first().click()
        const content = tool.locator('[data-slot="accordion-content"]').first()
        await expect(content).toBeVisible()
        await content.evaluate((el) => Promise.all(el.getAnimations().map((a) => a.finished)))
        await page.waitForTimeout(300)
        await expect(content).toContainText('option_01')
        await shot(page, info, `${size.name}-expanded`)

        // The frame never scrolls: only its body does.
        expect(await sheet.evaluate((el) => el.scrollTop)).toBe(0)

        // The body reaches the bottom of the frame (no blank band under it).
        const frameBox = (await sheet.boundingBox())!
        const body = sheet.locator('.overflow-y-auto').first()
        const bodyBox = (await body.boundingBox())!
        expect(frameBox.y + frameBox.height - (bodyBox.y + bodyBox.height)).toBeLessThan(64)

        // Scrolled to the end, the end of the expanded tool is inside the body.
        await body.evaluate((el) => {
          el.scrollTop = el.scrollHeight
        })
        await shot(page, info, `${size.name}-scrolled`)
        const end = (await content.boundingBox())!
        const bodyAfter = (await body.boundingBox())!
        expect(end.y + end.height).toBeLessThanOrEqual(bodyAfter.y + bodyAfter.height + 1)
      } finally {
        await request.dispose()
        const gone = await api(page, 'DELETE', `/api/v1/sensors/${id}`)
        expect(gone.status, `delete the sensor: ${gone.text.slice(0, 300)}`).toBeLessThan(300)
      }
    }
  )
}
