import { test, expect } from '../fixtures/authenticated-page'
import { isFindingsList } from '../helpers/findings-list'

/**
 * Finding detail page header and the findings list's title buttons.
 *
 * Regressions this guards:
 *   1. The header labelled every non-target asset "Repository:", so a finding
 *      on a domain or IP read as a code finding. The asset now sits in the
 *      properties rail with its real type.
 *   2. "Activity (0)" in the header while the feed showed an entry (the
 *      synthetic "Recorded by ..." item was not counted). Activity is now the
 *      shared ActivityPanel, opened from the rail's "Activity" summary.
 *   3. Every title button in the findings list was announced as "View finding
 *      details"; its accessible name now carries the finding's title.
 */

type ListedFinding = {
  id: string
  title?: string
  message?: string
  source: string
  asset?: { type?: string }
}

const TARGET_SOURCES = new Set(['pentest', 'bug_bounty', 'red_team', 'manual'])

async function listFindings(page: import('@playwright/test').Page): Promise<ListedFinding[]> {
  const res = page.waitForResponse((r) => isFindingsList(r.url()) && r.ok(), {
    timeout: 60_000,
  })
  await page.goto('/findings')
  const body = (await (await res).json()) as { data?: ListedFinding[] }
  return body.data ?? []
}

test.describe('Finding detail header', { tag: ['@findings', '@smoke'] }, () => {
  test('names the primary asset by its type', async ({ page }) => {
    const findings = await listFindings(page)
    const f = findings.find(
      (x) => !TARGET_SOURCES.has(x.source) && x.asset?.type && x.asset.type !== 'repository'
    )
    test.skip(!f, 'Needs a scanner finding on a non-repository asset (e.g. a domain)')

    await page.goto(`/findings/${f!.id}`)
    await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible({ timeout: 30_000 })
    // The properties rail names the asset's type under its name
    // ("Domain · Critical asset · Public"), never "Repository" for a domain.
    const rail = page.getByRole('complementary', { name: 'Finding properties' })
    await expect(rail.getByText('Asset', { exact: true })).toBeAttached()
    await expect(rail.getByText(/^Repository\b/)).toHaveCount(0)
    if (f!.asset!.type === 'domain') {
      await expect(rail.getByText(/^Domain\b/)).toBeAttached()
    }
  })

  test('the Activity summary opens the panel, by click and by old ?tab=activity links', async ({
    page,
  }) => {
    const findings = await listFindings(page)
    test.skip(findings.length === 0, 'Needs a finding')

    await page.goto(`/findings/${findings[0].id}`)
    // Activity is not a tab any more.
    await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible({ timeout: 30_000 })
    await expect(page.getByRole('tab', { name: /^Activity/ })).toHaveCount(0)

    const trigger = page.getByRole('button', { name: /^Activity, / })
    await trigger.click()
    const panel = page.getByRole('dialog', { name: /Activity/ })
    await expect(panel).toBeVisible()
    await expect(page).toHaveURL(/[?&]activity=open/)
    await panel.getByRole('radio', { name: 'All' }).click()
    const feed = panel.getByRole('list', { name: 'Activity' })
    await expect(feed).toBeVisible({ timeout: 30_000 })
    expect(await feed.getByRole('listitem').count()).toBeGreaterThan(0)

    // Esc closes it and focus returns to the summary.
    await page.keyboard.press('Escape')
    await expect(panel).toBeHidden()
    await expect(trigger).toBeFocused()

    // An old link to the Activity tab opens the panel.
    await page.goto(`/findings/${findings[0].id}?tab=activity`)
    await expect(page.getByRole('dialog', { name: /Activity/ })).toBeVisible({ timeout: 30_000 })
    await expect(page).toHaveURL(/[?&]activity=open/)
    await expect(page).not.toHaveURL(/tab=activity/)
  })
})

test.describe('Finding deadline', { tag: ['@findings'] }, () => {
  test('its page and the list tell the same time left', async ({ page }) => {
    await page.goto('/findings')
    const row = page
      .locator('tbody tr')
      .filter({ has: page.locator('[data-slot="sla-countdown"]') })
      .first()
    await expect(row).toBeVisible({ timeout: 30_000 })
    const words = await row
      .locator('[data-slot="sla-countdown"]')
      .evaluate((e) => e.lastChild?.textContent ?? '')
    expect(words).toMatch(/\d/)
    const link = row.getByRole('link', { name: /, view details$/ })
    const id = /[0-9a-f-]{36}/.exec((await link.getAttribute('href')) ?? '')![0]
    await link.click()
    const drawer = page.getByRole('dialog')
    await expect(drawer.getByText(words, { exact: true }).first()).toBeVisible()
    await page.goto(`/findings/${id}`)
    await expect(
      page
        .getByRole('complementary', { name: 'Finding properties' })
        .getByText(words, { exact: true })
        .first()
    ).toBeAttached({ timeout: 30_000 })
  })
})

test.describe('Findings list', { tag: ['@findings', '@smoke'] }, () => {
  test("each title link's accessible name includes the finding title", async ({ page }) => {
    const findings = await listFindings(page)
    test.skip(findings.length === 0, 'Needs a finding')

    await expect(
      page.getByRole('button', { name: 'View finding details', exact: true })
    ).toHaveCount(0)
    const first = findings[0]
    const title = (first.title || first.message || '').trim()
    test.skip(!title, 'First finding has no title')
    // The title is the row's link to the finding: "{title}, view details" (its
    // name starts with the visible title; the target line is outside it).
    const escaped = title.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    await expect(
      page.getByRole('link', { name: new RegExp(`^${escaped}, view details$`) }).first()
    ).toBeVisible()
  })
})

test.describe('Finding detail section headings', { tag: ['@findings'] }, () => {
  // The shared DetailSection heading row wraps: the title never collapses and
  // its actions never run past the section, at a phone width and at a
  // desktop width. (Proof of fix keeps its actions in its method rows:
  // 08-finding-proof-of-fix.spec.ts.)
  for (const width of [360, 1280]) {
    test(`titles stay visible and actions stay inside their section at ${width}px`, async ({
      page,
    }) => {
      await page.setViewportSize({ width, height: 900 })
      const findings = await listFindings(page)
      test.skip(findings.length === 0, 'Needs a finding')

      await page.goto(`/findings/${findings[0].id}`)
      await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible({
        timeout: 30_000,
      })
      // Proof of fix is a block with its own heading now (not a DetailSection),
      // so a finding may show only that block, only shared section heads, or both.
      const heads = page.locator('[data-slot="detail-section-head"]')
      const proof = page.getByRole('region', { name: 'Proof of fix' })
      await expect
        .poll(async () => (await heads.count()) + (await proof.count()), { timeout: 30_000 })
        .toBeGreaterThan(0)

      const boxes = await heads.evaluateAll((els) =>
        els.map((head) => {
          const section = head.closest('section')!.getBoundingClientRect()
          const title = head.querySelector('h3')!.getBoundingClientRect()
          const actions = head.querySelector('[data-slot="detail-section-actions"]')
          const a = actions?.getBoundingClientRect()
          return {
            name: head.querySelector('h3')!.textContent,
            titleWidth: title.width,
            sectionLeft: section.left,
            sectionRight: section.right,
            actionsRight: a ? a.right : null,
            actionsLeft: a ? a.left : null,
          }
        })
      )
      for (const b of boxes) {
        expect(b.titleWidth, `${b.name}: title has width`).toBeGreaterThan(20)
        if (b.actionsRight !== null && b.actionsLeft !== null) {
          expect(b.actionsRight, `${b.name}: actions inside right edge`).toBeLessThanOrEqual(
            b.sectionRight + 1
          )
          expect(b.actionsLeft, `${b.name}: actions inside left edge`).toBeGreaterThanOrEqual(
            b.sectionLeft - 1
          )
        }
      }

      if (await proof.count()) {
        await expect(proof.getByRole('heading', { level: 2 })).toBeVisible()
        const region = (await proof.boundingBox())!
        const actions = await proof
          .locator('[data-slot="proof-method-actions"]')
          .evaluateAll((els) =>
            els.map((el) => {
              const r = el.getBoundingClientRect()
              return { left: r.left, right: r.right }
            })
          )
        for (const a of actions) {
          expect(a.right, 'Proof of fix: actions inside right edge').toBeLessThanOrEqual(
            region.x + region.width + 1
          )
          expect(a.left, 'Proof of fix: actions inside left edge').toBeGreaterThanOrEqual(
            region.x - 1
          )
        }
      }
    })
  }

  for (const size of [
    { width: 1440, height: 900 },
    { width: 390, height: 844 },
  ]) {
    test(`the line under the status keeps its distance at ${size.width}px`, async ({ page }) => {
      const f = (await listFindings(page)).find((x) => !TARGET_SOURCES.has(x.source))
      test.skip(!f, 'Needs a scanner finding')
      const own = `/api/v1/findings/${f!.id}`
      const deadline = new Date(Date.now() + 14 * 86_400_000).toISOString()
      const fields = { status: 'new', turn: 'check', sla_deadline: deadline }
      await page.route(new RegExp(`${own}(/view)?(\\?.*)?$`), async (route) => {
        if (route.request().method() !== 'GET') return route.fallback()
        const response = await route.fetch()
        const body = (await response.json()) as { parts?: Record<string, { body?: object }> }
        const part = body.parts?.[own]
        if (part) part.body = { ...part.body, ...fields }
        return route.fulfill({ response, json: body.parts ? body : { ...body, ...fields } })
      })
      await page.setViewportSize(size)
      await page.goto(`/findings/${f!.id}`)
      const list = page.getByRole('group', { name: 'Properties' }).filter({ visible: true }).first()
      await expect(list.locator('[data-slot=finding-turn]')).toBeVisible({ timeout: 30_000 })

      // From the last line of words of a row to what comes below it.
      const gaps = await list.evaluate((el, phone) => {
        const row = (label: string) =>
          [...el.querySelectorAll('[data-slot=property-row]')].find(
            (r) => r.querySelector('dt')?.textContent === label
          )!
        const lastLine = (r: Element) => {
          const range = document.createRange()
          range.selectNodeContents(r.querySelector('dd')!)
          return Math.max(
            ...[...range.getClientRects()].filter((c) => c.height > 0).map((c) => c.bottom)
          )
        }
        const status = row('Status')
        const sla = row('SLA due')
        const severity = row('Severity').querySelector('dd button')!
        const rule = phone ? sla : sla.closest('[data-slot=property-group]')!
        return {
          status:
            (phone ? status : severity).getBoundingClientRect()[phone ? 'bottom' : 'top'] -
            lastLine(status),
          sla: rule.getBoundingClientRect().bottom - lastLine(sla),
        }
      }, size.width < 768)
      expect(Math.abs(gaps.status - gaps.sla), JSON.stringify(gaps)).toBeLessThanOrEqual(1.5)
      expect(gaps.status, 'the line has air below it').toBeGreaterThanOrEqual(6)
      await page.unrouteAll({ behavior: 'ignoreErrors' })
    })
  }
})
