import type { Locator, Page } from '@playwright/test'
import { test, expect } from '../fixtures/authenticated-page'
import { openFindingsPhoneSelect } from '../helpers/table'

/**
 * The assistant's window (docs: server/docs/architecture/ai-assistant.md). The
 * stack has no AI model, so the assistant's own API is answered here; the page
 * around it is real. The window floats above the page, which keeps its width;
 * on a phone it is a sheet from below.
 */

const CONVERSATION = '01a12aa1-8071-74f1-999a-9de298f5b787'
const FINDING = '01a12aa1-8071-74f1-999a-9de298f5b788'

async function withAssistant(page: Page, step: object = {}) {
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
        steps: [{ tool: 'list_findings', ...step }],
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

/** Waits until the two boxes do not overlap. */
const expectApart = (one: Locator, other: Locator) =>
  expect
    .poll(async () => {
      const [a, b] = [await one.boundingBox(), await other.boundingBox()]
      if (!a || !b) return 'not on the screen'
      const apart =
        a.y + a.height <= b.y ||
        b.y + b.height <= a.y ||
        a.x + a.width <= b.x ||
        b.x + b.width <= a.x
      return apart ? 'apart' : 'overlapping'
    })
    .toBe('apart')

for (const width of [1440, 1280, 768, 390]) {
  test(`ask and read an answer at ${width}`, { tag: ['@shell'] }, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 })
    await withAssistant(page)
    await page.goto('/findings')
    await expect(askButton(page)).toBeVisible()
    const before = await page.locator('[data-page-root]').boundingBox()
    const button = (await askButton(page).boundingBox())!
    await askButton(page).click()

    const phone = width < 768
    const panel = phone ? page.getByRole('dialog') : page.getByRole('region', { name: 'Ask' })
    await expect(panel).toBeVisible()
    if (!phone) {
      // Its size once it has opened.
      await expect.poll(async () => (await panel.boundingBox())!.width).toBe(400)
      const box = (await panel.boundingBox())!
      // The page may keep room for its scrollbar: the window ends where the button did.
      expect(Math.round(box.x + box.width)).toBe(Math.round(button.x + button.width))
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

// server/docs/specs/assistant-window-motion.md, R9.
test(
  'its label is never over the window, nor back when it closes',
  { tag: ['@shell'] },
  async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await withAssistant(page)
    await page.goto('/findings')
    const button = askButton(page)
    await expect(button).toBeVisible()
    const label = page.locator('[data-slot="tooltip-content"]')
    const at = (await button.boundingBox())!
    const [x, y] = [at.x + at.width / 2, at.y + at.height / 2]
    const comeBack = async () => {
      await page.mouse.move(x - 200, y - 100)
      await page.mouse.move(x, y, { steps: 8 })
    }
    // Twice: the window's file loads with the first press only.
    for (const _ of [1, 2]) {
      await comeBack()
      await expect(label).toBeVisible()
      await page.evaluate(() => {
        const w = window as unknown as { __both: number; __stop?: boolean }
        w.__both = 0
        w.__stop = false
        const look = () => {
          if (
            document.querySelector('[data-slot="assistant-window"]') &&
            document.querySelector('[data-slot="tooltip-content"]')
          )
            w.__both++
          if (!w.__stop) requestAnimationFrame(look)
        }
        look()
      })
      await page.mouse.down()
      await page.mouse.up()
      const panel = page.getByRole('region', { name: 'Ask' })
      await expect.poll(async () => (await panel.boundingBox())?.width).toBe(400)
      await page.keyboard.press('Escape')
      await expect(page.locator('[data-slot="assistant-window"]')).toHaveCount(0)
      await expect(button).toBeFocused()
      // The pointer still rests on the button; a small move on it changes nothing.
      await page.mouse.move(x + 3, y + 3, { steps: 3 })
      await page.waitForTimeout(900)
      await expect(label).toHaveCount(0)
      const both = await page.evaluate(() => {
        const w = window as unknown as { __both: number; __stop?: boolean }
        w.__stop = true
        return w.__both
      })
      expect(both, 'frames with the label and the window').toBe(0)
    }
    await comeBack()
    await expect(label).toBeVisible()
    // In steps, as a hand does: the label waits to see where the pointer goes.
    await page.mouse.move(x - 200, y - 100, { steps: 8 })
    await expect(label).toHaveCount(0)
    await page.keyboard.press('Shift+Tab')
    await page.keyboard.press('Tab')
    await expect(button).toBeFocused()
    await expect(label).toBeVisible()
  }
)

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

test(
  'the window keeps the focus from a drawer that is slow to leave',
  { tag: ['@findings', '@shell'] },
  async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await withAssistant(page)
    await page.goto('/findings')
    await page.waitForLoadState('networkidle')
    await page
      .getByRole('link', { name: /E2E finding.*, view details$/ })
      .first()
      .click()
    const drawer = page.getByRole('dialog')
    await expect(drawer).toBeVisible()
    // A busy computer: the drawer is still there when the window opens. It stays
    // until the test lets it go.
    const hold = await page.addStyleTag({
      content: '[role=dialog][data-state=closed] { animation-play-state: paused !important }',
    })
    await drawer
      .getByRole('button', { name: /more|actions/i })
      .first()
      .click()
    await page.getByRole('menuitem', { name: 'Ask about this' }).click()
    const question = page.getByRole('region', { name: 'Ask' }).getByRole('textbox')
    await expect(question).toBeFocused()
    await expect(drawer).toHaveCount(1)
    await question.pressSequentially('Is it')
    await hold.evaluate((style) => (style as Element).remove())
    await expect(drawer).toHaveCount(0)
    // The focus is given back in a task after the drawer has gone.
    await page.waitForTimeout(300)
    await expect(question).toBeFocused()
    await page.keyboard.type(' open?')
    await expect(question).toHaveValue('Is it open?')
  }
)

for (const width of [1440, 390]) {
  test(
    `a finding offers a question about itself at ${width}`,
    { tag: ['@findings'] },
    async ({ page }) => {
      await page.setViewportSize({ width, height: 900 })
      await withAssistant(page)
      await page.goto('/findings')
      await page.waitForLoadState('networkidle')
      await page
        .getByRole('link', { name: /E2E finding.*, view details$/ })
        .first()
        .click()
      const drawer = page.getByRole('dialog')
      await expect(drawer).toBeVisible()
      const sent: string[] = []
      page.on('request', (r) => {
        if (r.method() !== 'GET' && r.url().includes('/assistant/')) sent.push(r.url())
      })
      await drawer
        .getByRole('button', { name: /more|actions/i })
        .first()
        .click()
      await page
        .getByRole('menuitem', { name: 'Ask about this' })
        .or(page.getByRole('button', { name: 'Ask about this' }))
        .first()
        .click()
      const panel =
        width < 768
          ? page.getByRole('dialog', { name: 'Ask' })
          : page.getByRole('region', { name: 'Ask' })
      await expect(panel).toBeVisible()
      await expect(panel.getByTestId('assistant-context')).toContainText('E2E finding')
      if (width >= 768) {
        await expect(drawer).toBeHidden()
        await expect(panel.getByRole('textbox')).toBeFocused()
      }
      // It only opens the window: the person writes and sends the question.
      await page.waitForLoadState('networkidle')
      await expect(panel.getByRole('textbox')).toHaveValue('')
      expect(sent).toEqual([])
    }
  )

  test(`the button covers no save bar at ${width}`, { tag: ['@shell'] }, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 })
    await withAssistant(page)
    await page.goto('/settings/general')
    await expect(askButton(page)).toBeVisible()
    const name = page.getByRole('textbox').first()
    await name.fill(`${await name.inputValue()} x`)
    const bar = page.locator('[data-slot="settings-save-bar"]')
    await expect(bar).toBeVisible()
    await expectApart(askButton(page), bar)
  })

  test(
    `selected rows keep their bar clear at ${width}`,
    { tag: ['@findings'] },
    async ({ page }) => {
      await page.setViewportSize({ width, height: 900 })
      await withAssistant(page)
      await page.goto('/findings')
      await page.waitForLoadState('networkidle')
      const phone = width < 768
      if (phone) await openFindingsPhoneSelect(page)
      await page
        .getByRole('checkbox', { name: /^select finding/i })
        .first()
        .check()
      const bar = page.locator('[data-slot="bulk-action-bar"]')
      await expect(bar).toBeVisible()
      await expectApart(askButton(page), bar)
      if (phone) return // the window is a sheet over the whole page there

      await askButton(page).click()
      const panel = page.getByRole('region', { name: 'Ask' })
      await expect(panel).toBeVisible()
      await expectApart(panel, bar)
      expect((await panel.boundingBox())!.y, 'it stays under the top bar').toBeGreaterThanOrEqual(
        48
      )
      await bar.getByRole('button', { name: 'Clear selection' }).click()
      await expect(bar).toBeHidden()
      await expect
        .poll(async () => {
          const b = (await panel.boundingBox())!
          return Math.round(b.y + b.height)
        }, 'it comes down again')
        .toBe(900 - 16)
    }
  )

  test(`the end of a long list is free at ${width}`, { tag: ['@findings'] }, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 })
    await withAssistant(page)
    await page.goto('/findings')
    await page.waitForLoadState('networkidle')
    await expect(askButton(page)).toBeVisible()
    const pager = page.locator(
      width < 768 ? 'main [data-slot="phone-more-footer"]' : 'main [data-slot="data-table-pager"]'
    )
    await expect(pager).toBeAttached()
    const content = page.locator('#content')
    expect(
      await content.evaluate((m) => m.scrollHeight - m.clientHeight),
      'the list is longer than the screen'
    ).toBeGreaterThan(0)
    await content.evaluate((m) => m.scrollTo(0, m.scrollHeight))
    await expect(pager).toBeInViewport({ ratio: 1 })
    await expectApart(askButton(page), pager)
  })
}

/** A message of the page is read beside the button and the window, not over them. */
for (const width of [1440, 768, 390]) {
  test(
    `a message covers neither button nor window at ${width}`,
    { tag: ['@shell'] },
    async ({ page }) => {
      await page.setViewportSize({ width, height: 900 })
      await withAssistant(page)
      await page.goto('/findings')
      await page.waitForLoadState('networkidle')
      const href = await page
        .getByRole('link', { name: /E2E finding.*, view details$/ })
        .first()
        .getAttribute('href')
      const id = /[0-9a-f-]{36}/.exec(href ?? '')![0]
      await page.goto(`/findings/${id}`)
      await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible()

      const message = page.locator('[data-sonner-toast]').first()
      const raise = async () => {
        await page.getByRole('button', { name: 'More actions' }).first().click()
        await page
          .getByRole('menuitem', { name: 'Copy link' })
          .or(page.getByRole('button', { name: 'Copy link' }))
          .first()
          .click()
        await expect(message).toBeVisible()
      }
      await raise()
      await expectApart(message, askButton(page))
      if (width < 768) return // the window is a sheet over the whole page there

      await expect(message).toBeHidden({ timeout: 15_000 })
      await askButton(page).click()
      const panel = page.getByRole('region', { name: 'Ask' })
      await expect(panel).toBeVisible()
      await raise()
      // Without room beside the window the message lies above the question box.
      await expectApart(message, width >= 1280 ? panel : panel.getByRole('textbox'))
    }
  )
}

// Scenarios 55 to 57: the answer is a stand-in, the list and its numbers are real.
for (const width of [1440, 390]) {
  test(
    `the filter behind an answer opens the same list at ${width}`,
    { tag: ['@findings'] },
    async ({ page }) => {
      await page.setViewportSize({ width, height: 900 })
      const total = async (query: string) =>
        (
          (await (await page.request.get(`/api/v1/findings?per_page=1&${query}`)).json()) as {
            total: number
          }
        ).total
      const base = 'practice_not=compliance&state=open'
      await withAssistant(page, {
        list: `/findings?informational=false&${base}&severity=critical`,
        total: await total(`${base}&severity=critical`),
        empty: false,
      })
      const models: string[] = []
      page.on('request', (r) => {
        if (r.method() === 'POST' && r.url().endsWith('/messages')) models.push(r.url())
      })
      await page.goto('/findings')
      await askButton(page).click()
      const panel =
        width < 768 ? page.getByRole('dialog') : page.getByRole('region', { name: 'Ask' })
      await panel.getByRole('button', { name: 'What should I fix first?' }).click()
      const filter = panel.getByTestId('assistant-filter')
      await expect(filter).toContainText('Severity: Critical')
      await expect(filter).toContainText('State: Open')
      expect(await sideways(page), 'nothing scrolls sideways').toBeLessThanOrEqual(0)

      await filter.getByRole('button', { name: 'Remove filter Severity: Critical' }).click()
      const found = panel.getByTestId('assistant-found')
      await expect(found.getByRole('status')).toHaveText(/^[\d,.]+ findings? now$/)
      const said = (await found.getByRole('status').textContent())!.replace(/\D/g, '')
      expect(Number(said)).toBeGreaterThan(0)
      await expect(found.getByRole('button', { name: 'Put back' })).toBeFocused()
      expect(models, 'questions to the model').toHaveLength(1)

      await found.getByRole('link', { name: /in the list/ }).click()
      await expect(page).toHaveURL(/\/findings\?/)
      await expect
        .poll(async () =>
          // The visible number; its sentence for assistive technology is beside it.
          (
            await page
              .locator('[data-slot="list-count"] [aria-hidden="true"]')
              .first()
              .textContent()
          )?.replace(/\D/g, '')
        )
        .toBe(said)
    }
  )
}

// Scenario 60.
const questions = Array.from({ length: 8 }, (_, i) => ({
  kind: 'triage',
  id: `01a12aa1-8071-74f1-999a-9de298f5b7a${i}`,
  state: 'completed',
  needs_look: true,
  findings: 1,
  finding: { id: FINDING, title: `Outdated TLS ${i}`, severity: 'high', location: 'web-01' },
  asked_at: '2026-12-27T08:00:00Z',
}))

for (const [name, path, control] of [
  ['the menu of a row', '/findings', /^Actions for/],
  ['the button of an AI question', '/ai-work', 'Keep it as it is'],
  ['adding files', '/settings/ai/knowledge', 'Add .md or .txt files'],
] as const) {
  test(
    `on a phone the button leaves ${name} free`,
    { tag: ['@findings', '@settings'] },
    async ({ page }) => {
      await page.setViewportSize({ width: 390, height: 844 })
      await withAssistant(page)
      await page.route('**/api/v1/findings/ai-triage/requests*', (route) =>
        route.fulfill({
          json: {
            data: questions,
            counts: { needs_look: 8, working: 0, finished: 0 },
            total: 8,
            page: 1,
            per_page: 20,
          },
        })
      )
      await page.goto(path)
      await page.waitForLoadState('networkidle')
      const button = page.locator('[data-slot="ask-button"]')
      await expect(button).toBeVisible()
      const last = page.locator('main').getByRole('button', { name: control }).last()
      await expect(last).toBeAttached()
      const content = page.locator('#content')
      await content.evaluate((m) => m.scrollTo(0, m.scrollHeight))
      // At the end the button is there, and beside the last control.
      await expect(button).not.toHaveAttribute('data-aside')
      await expect(last).toBeInViewport({ ratio: 1 })
      await expectApart(button, last)
    }
  )
}

test(
  'on a phone the button steps aside while the page is read',
  { tag: ['@findings'] },
  async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    await withAssistant(page)
    await page.goto('/findings')
    await page.waitForLoadState('networkidle')
    const button = page.locator('[data-slot="ask-button"]')
    await expect(button).toBeVisible()
    const at = (await button.boundingBox())!
    const content = page.locator('#content')
    const under = () =>
      page.evaluate(
        ([x, y]) => !!document.elementFromPoint(x, y)?.closest('[data-slot="ask-button"]'),
        [at.x + at.width / 2, at.y + at.height / 2]
      )
    await content.evaluate((m) => m.scrollBy(0, 120))
    await expect(button).toHaveAttribute('data-aside', 'true')
    // What lies there is the page's own again.
    expect(await under()).toBe(false)
    // A screen reader and the keyboard still find it.
    await expect(askButton(page)).toBeAttached()
    await page.keyboard.press('Tab')
    await button.focus()
    await expect(button).toHaveCSS('opacity', '1')
    await button.blur()
    await content.evaluate((m) => m.scrollBy(0, -60))
    await expect(button).not.toHaveAttribute('data-aside')
    await expect.poll(under).toBe(true)
  }
)

test('on a wide screen the button holds still', { tag: ['@findings'] }, async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 700 })
  await withAssistant(page)
  await page.goto('/findings')
  await page.waitForLoadState('networkidle')
  const button = page.locator('[data-slot="ask-button"]')
  await expect(button).toBeVisible()
  const content = page.locator('#content')
  await content.evaluate((m) => m.scrollBy(0, 120))
  expect(await content.evaluate((m) => m.scrollTop), 'the page scrolled').toBeGreaterThan(0)
  await page.waitForTimeout(300)
  await expect(button).not.toHaveAttribute('data-aside')
  await expect(button).toHaveCSS('opacity', '1')
})
