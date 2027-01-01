import type { Page, TestInfo } from '@playwright/test'
import { test, expect } from '../fixtures/authenticated-page'
import { isFindingsList } from '../helpers/findings-list'
import { findBreaks, formatBreaks } from '../helpers/text-breaks'

/**
 * What an AI did for a person (server/docs/specs/via-in-history.md): the
 * finding's Activity panel names the person first, then the application, with
 * one mark, and the findings list filters by "AI took part" from Add filter
 * and, on a phone, from the Filters sheet.
 *
 * Seeded by web/e2e/ci/seed.sh on "E2E evidence 01": one change and two
 * comments through two applications, the second with a long name nobody
 * vouches for. At 1440 and 390 wide nothing overlaps, is cut or scrolls
 * sideways. Every state is attached as a screenshot; the layout checks are
 * soft, so one run shows every state. Read-only.
 */

const TITLE = 'E2E evidence 01'

async function shot(page: Page, info: TestInfo, name: string) {
  // On disk under test-results/, and in the report.
  const path = info.outputPath(`${name}.png`)
  await page.screenshot({ path, animations: 'disabled' })
  await info.attach(name, { path, contentType: 'image/png' })
}

/** Text that overlaps, is cut or is broken inside a word, and sideways scroll. */
async function defects(page: Page, scope: string) {
  const { overlaps, clipped, brokenWords } = await findBreaks(page, { scope })
  const out = formatBreaks({
    overlaps,
    clipped,
    brokenWords,
    mixedRows: [],
    untranslated: [],
    emptyLabels: [],
    lopsided: [],
  })
  const sideways = await page.evaluate(
    () => document.documentElement.scrollWidth - document.documentElement.clientWidth
  )
  if (sideways > 0) out.push(`page scrolls sideways by ${sideways}px`)
  return out
}

/** In the Activity panel the mark makes no line taller and stays inside its entry. */
async function markDefects(page: Page) {
  return page.locator('[role="dialog"] li [data-testid="via-line"]').evaluateAll((lines) =>
    lines.flatMap((line) => {
      const mark = line.querySelector('[data-testid="ai-badge"]')
      if (!mark) return [`no mark: ${line.textContent}`]
      const lineHeight = parseFloat(getComputedStyle(line).lineHeight)
      const m = mark.getBoundingClientRect()
      const entry = line.closest('li')!.getBoundingClientRect()
      const out: string[] = []
      if (m.height > lineHeight) out.push(`mark ${m.height}px high on a ${lineHeight}px line`)
      if (m.left < entry.left - 0.5 || m.right > entry.right + 0.5) {
        out.push(`mark leaves its entry: ${line.textContent}`)
      }
      return out
    })
  )
}

/** A comment's time that wraps starts under the name, not under the avatar. */
async function strayTimes(page: Page) {
  return page.locator('article header').evaluateAll((headers) =>
    headers.flatMap((h) => {
      const name = h.querySelector('[data-testid="via-line"]')?.getBoundingClientRect()
      const time = h.querySelector('time')?.getBoundingClientRect()
      if (!name || !time) return [`no name or time: ${h.textContent}`]
      return time.left < name.left - 0.5 ? [`time left of the name: ${h.textContent}`] : []
    })
  )
}

/** The words of a comment stand in the typeface of the panel around them. */
async function otherFonts(page: Page) {
  return page.locator('[role="dialog"]').evaluate((panel) => {
    const font = getComputedStyle(panel).fontFamily
    const bodies = [...panel.querySelectorAll('article .wmde-markdown')]
    if (bodies.length === 0) return ['no comment text']
    return bodies.map((b) => getComputedStyle(b).fontFamily).filter((f) => f !== font)
  })
}

for (const size of [
  { name: 'desktop', width: 1440, height: 900 },
  { name: 'phone', width: 390, height: 844 },
]) {
  test(
    `AI contributions of a finding, from the filter to the Activity panel (${size.name})`,
    { tag: ['@findings'] },
    async ({ page }, info) => {
      await page.setViewportSize({ width: size.width, height: size.height })
      await page.goto('/findings')
      await page.waitForLoadState('networkidle')

      // The filter. The page also asks for counts with it (per_page=1), whose
      // answers are rightly empty here.
      const filtered = page.waitForResponse(
        (r) => {
          const q = new URL(r.url()).searchParams
          return (
            isFindingsList(r.url()) && q.get('via') === 'any' && q.get('per_page') !== '1' && r.ok()
          )
        },
        { timeout: 45_000 }
      )
      if (size.name === 'desktop') {
        await page.getByRole('button', { name: /add filter/i }).click()
        const picker = page.getByRole('dialog', { name: /add filter/i })
        const option = picker.getByRole('option', { name: 'AI took part' })
        await option.scrollIntoViewIfNeeded({ timeout: 20_000 })
        await shot(page, info, `${size.name}-1-add-filter`)
        await option.click()
        await expect(picker).toBeHidden()
      } else {
        await page.getByRole('button', { name: /^filters/i }).click()
        const sheet = page.getByRole('dialog', { name: 'Finding filters' })
        await sheet.getByRole('switch', { name: 'AI took part' }).click()
        await shot(page, info, `${size.name}-1-filters`)
        expect.soft(await defects(page, '[role="dialog"]'), 'filter sheet').toEqual([])
        await page.keyboard.press('Escape')
        await expect(sheet).toBeHidden()
        // The focus is back on the button; its tooltip would cover the page.
        await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur())
        await expect(page.getByRole('tooltip')).toHaveCount(0)
      }
      await expect(page).toHaveURL(/[?&]via=any(&|$)/)
      const list = (await (await filtered).json()) as { data?: { id: string; title: string }[] }
      expect(list.data?.map((f) => f.title)).toEqual([TITLE])
      await expect(
        page.getByTestId('filter-chip').filter({ hasText: 'AI took part' })
      ).toBeVisible()
      await expect(page.getByText(TITLE).filter({ visible: true }).first()).toBeVisible()
      await shot(page, info, `${size.name}-2-list`)
      expect.soft(await defects(page, 'main'), 'findings list').toEqual([])

      // The finding and its Activity panel.
      await page.goto(`/findings/${list.data![0].id}`)
      await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible({
        timeout: 30_000,
      })
      const trigger = page.getByRole('button', { name: /^Activity, / })
      await trigger.scrollIntoViewIfNeeded()
      await expect(trigger).toContainText('via Desktop assistant of the platform team')
      await shot(page, info, `${size.name}-3-finding`)
      await trigger.click()
      const panel = page.getByRole('dialog', { name: /Activity/ })
      await panel.getByRole('radio', { name: 'All' }).click()
      const lines = panel.getByTestId('via-line')
      await expect(lines).toHaveCount(3, { timeout: 30_000 })
      await expect(lines.filter({ hasText: 'via Claude' })).toHaveCount(2)
      const longName = lines.filter({ hasText: 'via Desktop assistant of the platform team' })
      await expect(longName).toHaveCount(1)
      await expect(longName).toContainText('AI application, not verified')
      await lines.first().scrollIntoViewIfNeeded()
      await shot(page, info, `${size.name}-4-activity`)
      expect.soft(await defects(page, '[role="dialog"]'), 'Activity panel').toEqual([])
      expect.soft(await strayTimes(page)).toEqual([])
      expect.soft(await otherFonts(page), 'font of the comments').toEqual([])
      // The reaction buttons, as a person with a mouse sees them.
      for (const comment of await panel.getByRole('article').all()) {
        await comment.hover()
        expect.soft(await defects(page, '[role="dialog"]'), 'comment actions').toEqual([])
      }
      await shot(page, info, `${size.name}-5-actions`)
      expect.soft(await markDefects(page)).toEqual([])
    }
  )
}
