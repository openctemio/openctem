import type { Page } from '@playwright/test'
import { test, expect } from '../fixtures/authenticated-page'

/**
 * Label and value rows on a phone: a value that fits stands at the end of its
 * label's line; one that does not fit on one line stands under its label and
 * reads from the left. A rule stands between rows, never after the last one
 * (the section or the card has its own). Before, a long value wrapped beside its label with a
 * ragged left edge. The rows get their long value here, so the check does not
 * depend on the seed.
 */
async function rows(page: Page) {
  return page.locator('main [data-slot="property-row"]').evaluateAll((all) =>
    all
      .filter((row) => row.getBoundingClientRect().height > 0)
      .map((row) => {
        const [dt, dd] = [row.querySelector('dt')!, row.querySelector('dd')!]
        return {
          label: dt.textContent,
          under: dd.getBoundingClientRect().top >= dt.getBoundingClientRect().bottom - 1,
          align: getComputedStyle(dd).textAlign,
          items: getComputedStyle(dd).alignItems,
          rule: parseFloat(getComputedStyle(row).borderBottomWidth) > 0,
          // Nothing of the same list comes after it.
          last:
            row === row.parentElement!.lastElementChild &&
            !row.closest('[data-slot="property-group"]:not(:last-child)'),
          sideways: row.scrollWidth > row.clientWidth + 1,
        }
      })
  )
}

test.describe('Property rows on a phone', { tag: ['@findings'] }, () => {
  test('a value that does not fit stands under its label, from the left', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    await page.goto('/findings')
    const link = page.locator('main a[href^="/findings/"]').first()
    await expect(link).toBeVisible({ timeout: 30_000 })
    await page.goto((await link.getAttribute('href'))!)
    const row = page.locator('main [data-slot="property-row"]').first()
    await expect(row).toBeVisible({ timeout: 30_000 })

    const fold = page.locator('main [data-slot="property-fold"][aria-expanded="false"]')
    if (await fold.first().isVisible()) await fold.first().click()
    const before = await rows(page)
    expect(before.some((r) => r.last)).toBe(true)
    expect(before.some((r) => !r.under)).toBe(true)
    for (const r of before) {
      expect(r.sideways, `${r.label}: sideways`).toBe(false)
      expect(r.rule, `${r.label}: rule below`).toBe(!r.last)
      expect(r.align, `${r.label}: text`).toBe(r.under ? 'start' : 'end')
      expect(r.items, `${r.label}: lines`).toMatch(r.under ? /start$/ : /end$/)
    }

    const value = row.locator('dd')
    const put = (text: string) => value.evaluate((dd, s) => void (dd.textContent = s), text)
    await put('Host names and domains, IP addresses, e-mail addresses, user names, secrets')
    await expect(row).toHaveAttribute('data-under', '')
    await expect(value).toHaveCSS('text-align', 'start')
    const label = (await row.locator('dt').boundingBox())!
    const box = (await value.boundingBox())!
    expect(box.y).toBeGreaterThanOrEqual(label.y + label.height - 1)
    expect(Math.abs(box.x - label.x)).toBeLessThanOrEqual(1)

    await put('Short')
    await expect(row).not.toHaveAttribute('data-under')
    await expect(value).toHaveCSS('text-align', 'end')
  })

  test('a long name keeps its label beside it, and every value ends at one edge', async ({
    page,
  }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    await openFirst(page)
    const assignee = page
      .locator('main [data-slot="property-row"]')
      .filter({ has: page.getByText('Assignee', { exact: true }) })
    await expect(assignee).toBeVisible()
    const name = assignee.locator('dd [data-cut-tooltip]')
    if (await name.count())
      await name.evaluate(
        (el) => void (el.textContent = 'a.very.long.account.name@demo.example.com')
      )
    await expect(assignee).not.toHaveAttribute('data-under')

    const date = page.locator('main [data-slot="sla-why"]').locator('xpath=..')
    test.skip(!(await date.isVisible()), 'the finding has no deadline')
    const ends = await date.evaluate((box) =>
      [...box.children].map((c) => Math.round(c.getBoundingClientRect().right))
    )
    expect(new Set(ends).size, `right edges ${ends}`).toBe(1)
  })
})

async function openFirst(page: Page) {
  await page.goto('/findings')
  const link = page.locator('main a[href^="/findings/"]').first()
  await expect(link).toBeVisible({ timeout: 30_000 })
  await page.goto((await link.getAttribute('href'))!)
  await expect(page.locator('main [data-slot="property-row"]').first()).toBeVisible({
    timeout: 30_000,
  })
}

test(
  'on a desktop every value starts at the same edge, on the line of its label',
  { tag: ['@findings'] },
  async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await openFirst(page)
    await expect(page.getByRole('button', { name: 'Link an existing issue' })).toBeVisible()
    // Where the first thing a person sees in each value starts: text, an icon, a
    // picture or a drawn box.
    const starts = await page.locator('main [data-slot="property-row"] dd').evaluateAll((all) =>
      all
        .filter((dd) => dd.getBoundingClientRect().height > 0)
        .map((dd) => {
          const xs: number[] = []
          const walk = document.createTreeWalker(dd, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT)
          for (let n = walk.nextNode(); n; n = walk.nextNode()) {
            if (n instanceof Text) {
              if (!n.data.trim()) continue
              const range = document.createRange()
              range.selectNodeContents(n)
              for (const r of range.getClientRects()) if (r.width > 1) xs.push(r.left)
            } else if (n instanceof Element) {
              const cs = getComputedStyle(n)
              const drawn =
                n instanceof SVGSVGElement ||
                cs.backgroundColor !== 'rgba(0, 0, 0, 0)' ||
                parseFloat(cs.borderLeftWidth) > 0
              const r = n.getBoundingClientRect()
              if (drawn && r.width > 1) xs.push(r.left)
            }
          }
          return {
            row: dd.previousElementSibling?.textContent,
            off: Math.round(Math.min(...xs) - dd.getBoundingClientRect().left),
          }
        })
    )
    expect(starts.length).toBeGreaterThan(5)
    expect(starts.filter((s) => Math.abs(s.off) > 1)).toEqual([])

    // The first words of a value stand on the line of its label. The priority is a
    // framed badge: its frame, not its smaller words, is centred on the label.
    const lines = await page.locator('main [data-slot="property-row"]').evaluateAll((all) => {
      const pen = document.createElement('canvas').getContext('2d')!
      const baseline = (root: Element) => {
        const walk = document.createTreeWalker(root, NodeFilter.SHOW_TEXT)
        for (let n = walk.nextNode(); n; n = walk.nextNode()) {
          const host = n.parentElement!
          if (!n.textContent?.trim() || host.closest('[data-slot="avatar"]')) continue
          const range = document.createRange()
          range.selectNodeContents(n)
          const r = range.getClientRects()[0]
          if (!r || r.width <= 1) continue
          const cs = getComputedStyle(host)
          pen.font = `${cs.fontWeight} ${cs.fontSize} ${cs.fontFamily}`
          return r.bottom - pen.measureText('x').fontBoundingBoxDescent
        }
        return undefined
      }
      return all
        .filter((row) => row.getBoundingClientRect().height > 0)
        .filter((row) => !row.querySelector('dd [data-slot="priority-badge"]'))
        .map((row) => {
          const [label, value] = [row.querySelector('dt')!, row.querySelector('dd')!]
          const [a, b] = [baseline(label), baseline(value)]
          return {
            row: label.textContent,
            off: a === undefined || b === undefined ? 0 : Math.round((b - a) * 10) / 10,
          }
        })
    })
    expect(lines.map((l) => l.row)).toContain('Tickets')
    expect(lines.filter((l) => Math.abs(l.off) > 1)).toEqual([])
  }
)
