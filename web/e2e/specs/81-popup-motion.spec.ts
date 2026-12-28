import type { Locator, Page } from '@playwright/test'
import { test, expect } from '../fixtures/authenticated-page'

/**
 * The motion of the shared popups (server/docs/specs/popup-motion.md): each kind
 * has one time and one curve, its backdrop goes with it, a button's tooltip does
 * not come up when its popup closes, and a phone sheet follows the finger.
 */

const EASE = 'cubic-bezier(0.2, 0, 0, 1)'
const SHEET = 'cubic-bezier(0.32, 0.72, 0, 1)'
const KINDS = {
  menu: { in: 150, out: 100, ease: EASE },
  dialog: { in: 200, out: 140, ease: EASE },
  panel: { in: 280, out: 180, ease: SHEET },
  sheet: { in: 320, out: 200, ease: SHEET },
}

interface Motion {
  /** The animated property, or `animation`. */
  what: string
  slot: string
  closing: boolean
  ms: number
  ease: string
}

/** Notes every animation and transition that a popup or a backdrop starts. */
async function watch(page: Page) {
  await page.evaluate(() => {
    const seen: Motion[] = []
    Object.assign(window, { __seen: seen })
    const note = (el: EventTarget | null, what: string, ms: string, ease: string) => {
      if (!(el instanceof HTMLElement) || !el.dataset.state) return
      const time = parseFloat(ms) * (ms.trim().endsWith('ms') ? 1 : 1000)
      const slot = el.dataset.slot ?? ''
      if (/content|overlay|sheet|sidebar/.test(slot))
        seen.push({ what, slot, closing: el.dataset.state === 'closed', ms: time, ease })
    }
    document.addEventListener(
      'animationstart',
      (e) => {
        // The empty animation that keeps a leaving sheet mounted moves nothing.
        if (e.animationName === 'drawer-leaves') return
        const css = getComputedStyle(e.target as Element)
        note(e.target, 'animation', css.animationDuration, css.animationTimingFunction)
      },
      true
    )
    document.addEventListener(
      'transitionrun',
      (e) => {
        if (e.propertyName !== 'transform' && e.propertyName !== 'opacity') return
        const css = getComputedStyle(e.target as Element)
        note(e.target, e.propertyName, css.transitionDuration, css.transitionTimingFunction)
      },
      true
    )
  })
}

const seen = (page: Page) =>
  page.evaluate(() => (window as unknown as { __seen: Motion[] }).__seen.splice(0))

async function expectKind(
  page: Page,
  kind: keyof typeof KINDS,
  closing: boolean,
  backdrop: boolean
) {
  const want = KINDS[kind]
  const found = (await seen(page)).filter((m) => m.closing === closing)
  expect(found.length, 'it moves').toBeGreaterThan(0)
  expect(found.some((m) => m.slot.endsWith('overlay'))).toBe(backdrop)
  for (const m of found) {
    expect(Math.round(m.ms), `${m.slot} ${closing ? 'out' : 'in'}`).toBe(
      closing ? want.out : want.in
    )
    expect(m.ease.replace(/\s+/g, ' '), m.slot).toBe(want.ease)
  }
}

interface Popup {
  name: string
  width: number
  path: string
  kind: keyof typeof KINDS
  backdrop: boolean
  surface: string
  button: (page: Page) => Locator
  /** The button has a tooltip, which must stay closed afterwards. */
  returns?: boolean
}

const POPUPS: Popup[] = [
  {
    name: 'menu',
    width: 1440,
    path: '/findings',
    kind: 'menu',
    backdrop: false,
    surface: '[data-slot="dropdown-menu-content"]',
    button: (page) => page.locator('[data-slot="header-create"]'),
    returns: true,
  },
  {
    name: 'detail panel',
    width: 1440,
    path: '/sensors',
    kind: 'panel',
    backdrop: true,
    surface: '[data-slot="detail-sheet"]',
    button: (page) => page.getByText('e2e-sensor', { exact: true }).locator('visible=true').first(),
  },
  {
    name: 'filter sheet',
    width: 390,
    path: '/findings',
    kind: 'sheet',
    backdrop: true,
    surface: '[data-slot="filter-sheet"]',
    button: (page) => page.locator('[data-slot="filter-button"]:visible').first(),
    returns: true,
  },
  {
    name: 'action sheet',
    width: 390,
    path: '/findings',
    kind: 'sheet',
    backdrop: true,
    surface: '[data-slot="action-sheet"]',
    button: (page) =>
      page
        .getByTestId('finding-phone-card')
        .first()
        .getByRole('button', { name: /^Actions for / }),
  },
  {
    name: 'sidebar',
    width: 390,
    path: '/findings',
    kind: 'sheet',
    backdrop: true,
    surface: '[data-slot="sidebar"][data-mobile="true"]',
    button: (page) => page.locator('[data-sidebar="trigger"]:visible').first(),
  },
]

for (const p of POPUPS) {
  test.describe(p.name, () => {
    test.beforeEach(async ({ page }) => {
      await page.setViewportSize({ width: p.width, height: 844 })
      await page.goto(p.path)
      await expect(p.button(page)).toBeVisible({ timeout: 30_000 })
      // Once, so that what loads on first use is there.
      await p.button(page).click()
      await expect(page.locator(p.surface)).toBeVisible()
      await page.waitForTimeout(600)
      await page.keyboard.press('Escape')
      await expect(page.locator(p.surface)).toHaveCount(0)
      await page.mouse.move(0, 400)
    })

    test('moves as its kind does', { tag: ['@shell'] }, async ({ page }) => {
      await watch(page)
      await p.button(page).click()
      await expect(page.locator(p.surface)).toBeVisible()
      await page.waitForTimeout(600)
      await expectKind(page, p.kind, false, p.backdrop)
      await page.mouse.move(0, 400)
      await page.keyboard.press('Escape')
      await expect(page.locator(p.surface)).toHaveCount(0)
      await expectKind(page, p.kind, true, p.backdrop)
      if (p.returns) {
        await expect(p.button(page)).toBeFocused()
        await page.waitForTimeout(700)
        await expect(page.getByRole('tooltip')).toHaveCount(0)
      }
    })

    test('does not move with reduced motion', { tag: ['@shell'] }, async ({ page }) => {
      await page.emulateMedia({ reducedMotion: 'reduce' })
      await watch(page)
      await p.button(page).click()
      await expect(page.locator(p.surface)).toBeVisible()
      await page.waitForTimeout(400)
      await page.keyboard.press('Escape')
      await expect(page.locator(p.surface)).toHaveCount(0)
      // A phone sheet fades.
      expect((await seen(page)).filter((m) => m.what !== 'opacity')).toEqual([])
    })
  })
}

test('a dialog, its backdrop and a tooltip', { tag: ['@shell'] }, async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/findings')
  const create = page.locator('[data-slot="header-create"]')
  await expect(create).toBeVisible({ timeout: 30_000 })
  const dialog = page.locator('[data-slot="dialog-content"]')
  await page.keyboard.press('Control+k')
  await expect(dialog).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(dialog).toHaveCount(0)
  await watch(page)
  await page.keyboard.press('Control+k')
  await expect(dialog).toBeVisible()
  await page.waitForTimeout(400)
  await expectKind(page, 'dialog', false, true)
  await page.keyboard.press('Escape')
  await expect(dialog).toHaveCount(0)
  await expectKind(page, 'dialog', true, true)

  await create.hover()
  await expect(page.getByRole('tooltip')).toHaveCount(1)
  await page.waitForTimeout(300)
  await expectKind(page, 'menu', false, false)
})

test.describe('on a touch screen', () => {
  test.use({ hasTouch: true, viewport: { width: 390, height: 844 } })

  test(
    'Close gives the focus back and no tooltip',
    { tag: ['@shell', '@phone'] },
    async ({ page }) => {
      await page.goto('/findings')
      const filters = page.locator('[data-slot="filter-button"]:visible').first()
      await expect(filters).toBeVisible({ timeout: 30_000 })
      await filters.tap()
      const sheet = page.locator('[data-slot="filter-sheet"]')
      await expect(sheet).toBeVisible()
      await page.waitForTimeout(500)
      await sheet.getByRole('button', { name: 'Close' }).tap()
      await expect(sheet).toHaveCount(0)
      await page.waitForTimeout(700)
      await expect(page.getByRole('tooltip')).toHaveCount(0)
    }
  )

  test('the action sheet follows the finger', { tag: ['@shell', '@phone'] }, async ({ page }) => {
    await page.goto('/findings')
    const card = page.getByTestId('finding-phone-card').first()
    await expect(card).toBeVisible({ timeout: 30_000 })
    await card.getByRole('button', { name: /^Actions for / }).tap()
    const sheet = page.locator('[data-slot="action-sheet"]')
    await expect(sheet).toBeVisible()
    await page.waitForTimeout(700)
    const rest = (await sheet.boundingBox())!
    const x = rest.x + rest.width / 2
    const from = rest.y + 10

    const drag = async (by: number, steps: number) => {
      await page.mouse.move(x, from)
      await page.mouse.down()
      for (let i = 1; i <= steps; i++) {
        await page.mouse.move(x, from + (by * i) / steps)
        await page.waitForTimeout(30)
      }
    }
    // A short way down: it is where the finger is, then it goes back.
    await drag(60, 12)
    const held = (await sheet.boundingBox())!
    expect(Math.abs(held.y - rest.y - 60), 'under the finger').toBeLessThan(16)
    await page.waitForTimeout(300)
    await page.mouse.up()
    await expect
      .poll(async () => Math.round((await sheet.boundingBox())!.y))
      .toBe(Math.round(rest.y))
    // Most of the way down: it closes.
    await drag(rest.height * 0.7, 12)
    await page.mouse.up()
    await expect(sheet).toHaveCount(0)
  })
})
