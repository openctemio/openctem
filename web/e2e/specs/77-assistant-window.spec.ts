import type { Page } from '@playwright/test'
import { test, expect } from '../fixtures/authenticated-page'

/**
 * The assistant's window (docs: server/docs/architecture/ai-assistant.md). The
 * stack has no AI model, so the assistant's own API is answered here; the page
 * around it is real. The window floats above the page, which keeps its width;
 * on a phone it is a sheet from below.
 */

const CONVERSATION = '01a12aa1-8071-74f1-999a-9de298f5b787'
const FINDING = '01a12aa1-8071-74f1-999a-9de298f5b788'

async function withAssistant(page: Page) {
  await page.route('**/api/v1/me/bootstrap*', async (route) => {
    const res = await route.fetch()
    const body = await res.json()
    await route.fulfill({
      response: res,
      json: { ...body, assistant: { enabled: true, can_configure: true } },
    })
  })
  await page.route('**/api/v1/assistant/**', async (route) => {
    const url = route.request().url()
    if (url.endsWith('/status'))
      return route.fulfill({ json: { enabled: true, can_configure: true } })
    if (url.endsWith('/messages')) {
      const answer = {
        id: 'a',
        role: 'assistant',
        content: `Fix this first [[finding:${FINDING}]].`,
        citations: [
          { type: 'finding', id: FINDING, label: 'Outdated TLS', href: `/findings/${FINDING}` },
        ],
        steps: [{ tool: 'list_findings' }],
        status: 'complete',
        unchecked_numbers: false,
        part_of_data: false,
        left_out: false,
        hidden: false,
        ai: true,
        created_at: new Date().toISOString(),
      }
      return route.fulfill({
        contentType: 'text/event-stream',
        body:
          'event: tool\ndata: {"tool":"list_findings","rows":5}\n\n' +
          `event: answer\ndata: ${JSON.stringify(answer)}\n\nevent: done\ndata: {}\n\n`,
      })
    }
    return route.fulfill({ status: 201, json: { id: CONVERSATION, title: 'q' } })
  })
}

const sideways = (page: Page) =>
  page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)

const askButton = (page: Page) => page.getByRole('button', { name: 'Ask', exact: true })

for (const width of [1440, 1280, 768, 390]) {
  test(`ask and read an answer at ${width}`, { tag: ['@shell'] }, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 })
    await withAssistant(page)
    await page.goto('/findings')
    await expect(askButton(page)).toBeVisible()
    const before = await page.locator('[data-page-root]').boundingBox()
    await askButton(page).click()

    const phone = width < 768
    const panel = phone ? page.getByRole('dialog') : page.getByRole('region', { name: 'Ask' })
    await expect(panel).toBeVisible()
    if (!phone) {
      const box = (await panel.boundingBox())!
      expect(box.width).toBe(400)
      expect(Math.round(box.x + box.width)).toBe(width - 16)
      expect(box.y).toBeGreaterThanOrEqual(48 + 16)
      expect(await page.locator('[data-page-root]').boundingBox()).toEqual(before)
      await panel.getByRole('button', { name: 'Larger' }).click()
      await expect.poll(async () => (await panel.boundingBox())!.width).toBeGreaterThan(690)
      await panel.getByRole('button', { name: 'Smaller' }).click()
    }
    await panel.getByRole('button', { name: 'What should I fix first?' }).click()
    const answer = panel.getByTestId('assistant-answer')
    await expect(answer.getByTestId('ai-answer')).toBeVisible()
    await expect(answer.getByRole('link', { name: 'Outdated TLS' }).last()).toHaveAttribute(
      'href',
      `/findings/${FINDING}`
    )
    expect(await sideways(page), 'nothing scrolls sideways').toBeLessThanOrEqual(0)

    await page.keyboard.press('Escape')
    await expect(panel).toBeHidden()
    await expect(askButton(page)).toBeFocused()
  })
}

test('nothing of it is asked for before it is opened', { tag: ['@shell'] }, async ({ page }) => {
  const asked: string[] = []
  page.on('request', (r) => {
    if (r.url().includes('/api/v1/assistant')) asked.push(r.url())
  })
  await withAssistant(page)
  await page.goto('/findings')
  await expect(askButton(page)).toBeVisible()
  await page.waitForLoadState('networkidle')
  expect(asked).toEqual([])
})

for (const width of [1440, 390]) {
  test(`the button covers no bar or pager at ${width}`, { tag: ['@shell'] }, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 })
    await withAssistant(page)
    await page.goto('/settings/general')
    await expect(askButton(page)).toBeVisible()
    const name = page.getByRole('textbox').first()
    await name.fill(`${await name.inputValue()} x`)
    const bar = page.locator('[data-slot="settings-save-bar"]')
    await expect(bar).toBeVisible()
    await expect
      .poll(async () => {
        const a = (await askButton(page).boundingBox())!
        const b = (await bar.boundingBox())!
        return a.y + a.height <= b.y || a.x >= b.x + b.width || a.y >= b.y + b.height
      })
      .toBe(true)
  })
}
