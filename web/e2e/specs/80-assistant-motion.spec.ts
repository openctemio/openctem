import type { Page } from '@playwright/test'
import { test, expect } from '../fixtures/authenticated-page'

/**
 * How the assistant's window opens and closes, read frame by frame
 * (server/docs/specs/assistant-window-motion.md). The assistant is turned on
 * here by its status alone; nothing is asked.
 */

const WINDOW = '[data-slot="assistant-window"], .assistant-sheet'

interface Frame {
  at: number
  opacity: number
  scale: number
  /** How far down it is: px. */
  down: number
  height: number
  /** Size and place of every box inside, in the window's own layout. */
  inside: string
}

async function withAssistant(page: Page) {
  await page.route('**/api/v1/me/bootstrap*', async (route) => {
    const res = await route.fetch()
    await route.fulfill({
      response: res,
      json: { ...(await res.json()), assistant: { enabled: true, can_configure: true } },
    })
  })
  await page.route('**/api/v1/assistant/status', (route) =>
    route.fulfill({ json: { enabled: true, can_configure: true } })
  )
}

/** Records the window in every frame until `stop`. `turn` closes or opens it on the way. */
async function record(page: Page, turn?: { below?: number; above?: number }) {
  await page.evaluate(
    ({ selector, turn }) => {
      const frames: Frame[] = []
      const state = { frames, on: true, turnedAt: -1 }
      Object.assign(window, { __motion: state })
      const look = () => {
        if (!state.on) return
        const el = document.querySelector<HTMLElement>(selector)
        if (el) {
          const css = getComputedStyle(el)
          const m = new DOMMatrix(css.transform === 'none' ? undefined : css.transform)
          const inside = [...el.querySelectorAll<HTMLElement>('*')]
            .filter((x) => x instanceof HTMLElement)
            .map((x) => [x.offsetLeft, x.offsetTop, x.offsetWidth, x.offsetHeight].join())
            .join(' ')
          const frame = {
            at: performance.now(),
            opacity: Number(css.opacity),
            scale: m.a,
            down: m.f,
            height: el.offsetHeight,
            inside,
          }
          frames.push(frame)
          const left = Math.max(frame.down / frame.height, (1 - frame.scale) / 0.14)
          if (
            turn &&
            state.turnedAt < 0 &&
            ((turn.below !== undefined && left < turn.below) ||
              (turn.above !== undefined && left > turn.above))
          ) {
            state.turnedAt = frames.length - 1
            document.dispatchEvent(
              new KeyboardEvent('keydown', { key: 'j', ctrlKey: true, bubbles: true })
            )
          }
        }
        requestAnimationFrame(look)
      }
      requestAnimationFrame(look)
    },
    { selector: WINDOW, turn }
  )
}

const recorded = (page: Page) =>
  page.evaluate(() => {
    const state = (
      window as unknown as { __motion: { frames: Frame[]; on: boolean; turnedAt: number } }
    ).__motion
    state.on = false
    return state
  })

const onItsWay = (f: Frame) => f.scale < 0.999 || f.down > 0.5 || f.opacity < 0.999
/** Waits until the last recorded frame is at rest, however slow the machine draws. */
const atRest = (page: Page) =>
  expect
    .poll(async () => {
      const last = await page.evaluate(() =>
        (window as unknown as { __motion: { frames: Frame[] } }).__motion.frames.at(-1)
      )
      return last ? onItsWay(last) : true
    })
    .toBe(false)
const toggle = (page: Page) => page.keyboard.press('Control+j')

for (const width of [1440, 390]) {
  const phone = width < 768
  for (const locale of ['en', 'vi'] as const) {
    test.describe(`${width}, ${locale}`, () => {
      const word = locale === 'vi' ? 'Hỏi' : 'Ask'
      test.beforeEach(async ({ page, baseURL }) => {
        await page.setViewportSize({ width, height: 900 })
        await page.context().addCookies([{ name: 'locale', value: locale, url: baseURL! }])
        await withAssistant(page)
        await page.goto('/findings')
        await expect(page.locator('[data-slot="ask-button"]')).toHaveAccessibleName(word)
      })

      const open = async (page: Page) => {
        await page.locator('[data-slot="ask-button"]').click()
        await expect(page.locator(WINDOW)).toBeVisible()
        // Longer than the motion: what moves after its end is recorded too.
        await page.waitForTimeout(900)
        await atRest(page)
      }

      test('opens and closes with a motion', { tag: ['@shell'] }, async ({ page }) => {
        await record(page)
        await open(page)
        const opening = (await recorded(page)).frames
        const [first, last] = [opening[0]!, opening.at(-1)!]
        expect(first.opacity < 1 || first.down > 0 || first.scale < 1, 'not there at once').toBe(
          true
        )
        if (phone) expect(first.down, 'from below the edge').toBeGreaterThan(first.height / 2)
        else expect(first.scale, 'out of the button').toBeLessThan(0.97)
        expect(onItsWay(last), 'at rest').toBe(false)
        expect(new Set(opening.map((f) => f.inside)).size, 'no box inside moves').toBe(1)

        await record(page)
        await page.keyboard.press('Escape')
        await expect(page.locator(WINDOW)).toHaveCount(0)
        const closing = (await recorded(page)).frames.filter(onItsWay)
        // A busy machine draws few frames of 140 ms.
        expect(closing.length, 'seen on its way out').toBeGreaterThan(0)
        expect(closing.at(-1)!.at - closing[0]!.at, 'nobody waits for it').toBeLessThan(600)
        await expect(page.locator('[data-slot="ask-button"]')).toBeFocused()
      })
    })
  }

  test.describe(`on the way at ${width}`, () => {
    test.beforeEach(async ({ page }) => {
      await page.setViewportSize({ width, height: 900 })
      await withAssistant(page)
      await page.goto('/findings')
      // Opened once, so that its files are there.
      await page.locator('[data-slot="ask-button"]').click()
      await expect(page.locator(WINDOW)).toBeVisible()
      await page.waitForTimeout(600)
    })
    /** How much of the way is still ahead, 0 at rest and 1 where it starts. */
    const ahead = (f: Frame) => (phone ? f.down / f.height : (1 - f.scale) / 0.14)

    test('closing it while it opens goes straight back', { tag: ['@shell'] }, async ({ page }) => {
      await toggle(page)
      await expect(page.locator(WINDOW)).toHaveCount(0)
      await record(page, { below: 0.7 })
      await toggle(page)
      await expect.poll(() => page.locator(WINDOW).count()).toBe(0)
      const { frames, turnedAt } = await recorded(page)
      expect(turnedAt).toBeGreaterThanOrEqual(0)
      const after = frames.slice(turnedAt + 1).map(ahead)
      after.forEach((v, i) => i > 1 && expect(v).toBeGreaterThanOrEqual(after[i - 1]! - 0.02))
    })

    test('opening it while it closes brings it back', { tag: ['@shell'] }, async ({ page }) => {
      await page.locator(`:is(${WINDOW}) textarea`).fill('half a questi')
      await record(page, { above: 0.1 })
      await toggle(page)
      await page.waitForTimeout(900)
      await atRest(page)
      const { frames, turnedAt } = await recorded(page)
      expect(turnedAt).toBeGreaterThanOrEqual(0)
      const after = frames.slice(turnedAt + 1).map(ahead)
      after.forEach((v, i) => i > 1 && expect(v).toBeLessThanOrEqual(after[i - 1]! + 0.02))
      expect(onItsWay(frames.at(-1)!)).toBe(false)
      await expect(page.locator(`:is(${WINDOW}) textarea`)).toHaveValue('half a questi')
    })

    test('reduced motion only fades it', { tag: ['@shell'] }, async ({ page }) => {
      await page.emulateMedia({ reducedMotion: 'reduce' })
      // What the browser starts, not what a busy machine draws of it.
      await page.evaluate((selector) => {
        const started: string[] = []
        Object.assign(window, { __started: started })
        document.addEventListener('transitionrun', (e) => {
          if ((e.target as Element).matches(selector)) started.push(e.propertyName)
        })
      }, WINDOW)
      await record(page)
      await toggle(page)
      await expect(page.locator(WINDOW)).toHaveCount(0)
      await toggle(page)
      await page.waitForTimeout(500)
      await atRest(page)
      const { frames } = await recorded(page)
      expect(frames.every((f) => f.scale === 1 && f.down === 0)).toBe(true)
      const started = await page.evaluate(
        () => (window as unknown as { __started: string[] }).__started
      )
      expect(started, 'a fade out and a fade in').toEqual(['opacity', 'opacity'])
      expect(frames.at(-1)!.opacity).toBe(1)
    })
  })
}

for (const closed of ['at once', 'at rest'] as const) {
  test(
    `the button pressed on the way out of a window closed ${closed}: it stays and has the focus`,
    { tag: ['@shell'] },
    async ({ page }) => {
      await page.setViewportSize({ width: 1440, height: 900 })
      await withAssistant(page)
      await page.goto('/findings')
      const button = page.locator('[data-slot="ask-button"]')
      await button.click()
      await expect(page.locator(WINDOW)).toBeVisible()
      await page.waitForTimeout(600)
      await page.keyboard.press('Escape')
      await expect(page.locator(WINDOW)).toHaveCount(0)

      // In the first frame after the close, on what lies under the pointer there:
      // a press sent from the test could arrive after its 140 ms.
      await page.evaluate(() => {
        const press = { on: '', leaving: false, same: false }
        Object.assign(window, { __press: press })
        let seen = false
        const look = () => {
          const win = document.querySelector('[data-slot="assistant-window"]')
          const open = win?.getAttribute('data-state') === 'open'
          seen ||= open
          if (open || !seen) return requestAnimationFrame(look)
          const r = document.querySelector('[data-slot="ask-button"]')!.getBoundingClientRect()
          const hit = document
            .elementFromPoint(r.x + r.width / 2, r.y + r.height / 2)
            ?.closest<HTMLElement>('button')
          press.leaving = win !== null
          press.on = hit?.dataset.slot ?? 'nothing'
          hit?.focus()
          hit?.click()
          requestAnimationFrame(() => {
            press.same = win?.isConnected === true && win.getAttribute('data-state') === 'open'
          })
        }
        requestAnimationFrame(look)
      })
      await button.click()
      await expect(page.locator(WINDOW)).toBeVisible()
      if (closed === 'at rest') await page.waitForTimeout(600)
      await page.keyboard.press('Escape')
      const pressed = () =>
        page.evaluate(
          () =>
            (window as unknown as { __press: { on: string; leaving: boolean; same: boolean } })
              .__press
        )
      await expect.poll(async () => (await pressed()).on).toBe('ask-button')
      // Longer than both motions: it is still there, open, with the focus inside.
      await page.waitForTimeout(600)
      // Closed in its first frames it has no way to go back and may be gone at once.
      const { leaving, same } = await pressed()
      if (closed === 'at rest') expect(leaving, 'pressed on the way out').toBe(true)
      if (leaving) expect(same, 'the same window turned round').toBe(true)
      await expect(page.locator(WINDOW)).toHaveAttribute('data-state', 'open')
      expect(
        await page.locator(WINDOW).evaluate((el) => el.contains(document.activeElement)),
        'the focus is in the window'
      ).toBe(true)
      await expect(button).not.toBeFocused()
    }
  )
}
