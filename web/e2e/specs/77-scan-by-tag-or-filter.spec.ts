import { test, expect } from '../fixtures/authenticated-page'
import type { Page, TestInfo } from '@playwright/test'

/**
 * Choosing a scan's targets by tag or filter, at a phone (390 px) and a
 * desktop (1440 px) width: the person adds a tag, reads how many assets
 * match, and saves the scan; its page shows the rule. Nothing scrolls
 * sideways. On the phone also in Vietnamese. The seed has an asset with the
 * tag "e2e".
 */

const TEXT = {
  en: {
    newScan: /new scan/i,
    byRule: 'By tag or filter',
    add: 'Add a condition to Assets',
    tag: 'Tag (any of)',
    match: /\d+ assets? match/,
    everyRun: 'Checked again at every run',
    done: /^done$/i,
    ruleAtRun: 'Each run checks the scope of the assets it finds.',
    addTargets: 'Add targets to see',
    groupMembers: 'Asset group members',
  },
  vi: {
    newScan: /lượt quét mới|quét mới|tạo lượt quét/i,
    byRule: 'Theo thẻ hoặc bộ lọc',
    add: 'Thêm điều kiện vào Tài sản',
    tag: 'Thẻ (có ít nhất một)',
    match: /\d+ tài sản khớp/,
    everyRun: 'Kiểm tra lại ở mỗi lần chạy',
    done: /^(xong|đóng)$/i,
    ruleAtRun: 'Mỗi lần chạy kiểm tra phạm vi của các tài sản tìm thấy.',
    addTargets: 'Thêm đích quét để xem',
    groupMembers: 'Thành viên của nhóm tài sản',
  },
}

async function shot(page: Page, info: TestInfo, name: string) {
  const width = page.viewportSize()?.width
  await info.attach(`${name}-${width}`, { body: await page.screenshot(), contentType: 'image/png' })
}

async function noSidewaysScroll(page: Page) {
  const wide = await page.evaluate(() =>
    [document.documentElement, ...document.querySelectorAll('[role="dialog"]')]
      .filter((el) => el.scrollWidth > el.clientWidth + 1)
      .map((el) => `${el.tagName} ${el.scrollWidth} > ${el.clientWidth}`)
  )
  expect(wide).toEqual([])
}

for (const [width, locale] of [
  [1440, 'en'],
  [390, 'en'],
  [390, 'vi'],
] as const) {
  test(
    `a scan chooses its targets by tag (${width}px, ${locale})`,
    { tag: ['@scans'] },
    async ({ page, baseURL }, info) => {
      const t = TEXT[locale]
      await page.context().addCookies([{ name: 'locale', value: locale, url: baseURL! }])
      await page.setViewportSize({ width, height: width < 768 ? 844 : 900 })
      const name = `By tag ${width} ${locale} ${Date.now()}`
      await page.goto('/scans')
      await page.getByRole('button', { name: t.newScan }).first().click()
      const wizard = page.getByRole('dialog').first()
      await wizard.getByRole('textbox').first().fill(name)
      const scanner = wizard.getByRole('combobox').first()
      if (await scanner.isVisible()) {
        await scanner.click()
        await page
          .getByRole('option', { name: /nuclei/i })
          .first()
          .click()
      }
      await wizard.getByTestId('wizard-next').click()

      await wizard.getByTestId('by-rule').click()
      const editor = page.getByTestId('selection-editor')
      await expect(editor).toBeVisible()
      // The sheet slides in: the picture is taken once it stands still.
      await page.waitForTimeout(600)
      await shot(page, info, `${locale}-1-empty`)
      await editor.getByRole('button', { name: t.add }).click()
      await page.getByRole('menuitem', { name: t.tag }).click()
      await editor.getByRole('combobox').click()
      await page.getByRole('option', { name: 'e2e', exact: true }).click()
      await page.keyboard.press('Escape')
      await expect(page.getByTestId('selection-matches')).toContainText(t.match)
      await expect(page.getByTestId('selection-matches')).toContainText(t.everyRun)
      await noSidewaysScroll(page)
      await shot(page, info, `${locale}-2-rule`)

      await page.getByRole('button', { name: t.done }).last().click()
      const entry = wizard.getByTestId('rule-entry')
      await expect(entry).toContainText('e2e')
      await expect(entry).toContainText(t.match)
      await noSidewaysScroll(page)
      await shot(page, info, `${locale}-3-targets`)

      for (let i = 0; i < 3; i++) await wizard.getByTestId('wizard-next').click()
      await expect(wizard.getByTestId('review-rule')).toContainText('e2e')
      // A rule is a target: nothing here asks for targets or speaks of groups.
      await expect(wizard).toContainText(t.ruleAtRun)
      await expect(wizard).not.toContainText(t.addTargets)
      await expect(wizard).not.toContainText(t.groupMembers)
      await noSidewaysScroll(page)
      await shot(page, info, `${locale}-4-review`)

      // The rule is what is saved, and the scan's page shows it.
      const saved = page.waitForResponse(
        (r) => r.url().endsWith('/api/v1/scans') && r.request().method() === 'POST'
      )
      await page.keyboard.press('Control+Enter')
      const answer = (await (await saved).json()) as {
        id: string
        asset_selection: unknown
        asset_selection_matched: number
        targets?: string[]
      }
      expect(answer.asset_selection).toEqual({
        v: 1,
        filter: { field: 'tag', op: 'in', value: ['e2e'] },
      })
      expect(answer.asset_selection_matched).toBeGreaterThan(0)
      expect(answer.targets ?? []).toEqual([])
      await page.goto(`/scans/${answer.id}?tab=configuration`)
      await expect(page.getByTestId('scan-selection').first()).toContainText('e2e')
      await noSidewaysScroll(page)
      await shot(page, info, `${locale}-5-scan-page`)
    }
  )
}
