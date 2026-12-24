import { test, expect } from '../fixtures/authenticated-page'
import { isFindingsList } from '../helpers/findings-list'

/**
 * Critical Flow #4: Findings filtered by asset
 *
 * Verifies the regression we hit before: opening findings with an
 * `?assetId=...` query param must show counts that match the actual
 * filtered list — not the unfiltered totals. Previously the summary
 * cards showed "9 critical" while the filtered table showed "1 critical".
 *
 * The check is:
 *   1. Pick an asset that has findings (from the findings list).
 *   2. Open /findings?assetId=<id>
 *   3. Read both the summary card count and the table row count.
 *   4. Assert summary count <= total table rows AND that the URL
 *      filter parameter is honoured.
 */

test.describe('Findings asset-id filter', { tag: ['@findings'] }, () => {
  test('findings page renders with no filter', async ({ page }) => {
    await page.goto('/findings')
    await page.waitForLoadState('networkidle')

    // Either a row, an empty state, or a filter chip area must exist.
    const filterArea = page
      .getByRole('table')
      .or(page.getByText(/no findings/i))
      .or(page.getByRole('region', { name: /finding/i }))
    await expect(filterArea.first()).toBeVisible({ timeout: 20_000 })
  })

  test('findings filtered by assetId honour the filter', async ({ page }) => {
    // Step 1: find assets with findings to filter by, from the findings list
    // itself. The asset list's finding_count is filled by the asynchronous
    // risk rescore, which has not run yet when this spec starts right after
    // the seed: picking by it skipped this test on every CI run (#3754).
    // Other specs close or resolve findings concurrently, so try each
    // candidate (most findings first) and use the first whose filtered list
    // is non-empty.
    const listRes = await page.request.get('/api/v1/findings?per_page=100')
    expect(listRes.ok()).toBeTruthy()
    const listed = ((await listRes.json()) as { data?: Array<{ asset_id?: string }> }).data ?? []
    const perAsset = new Map<string, number>()
    for (const f of listed) {
      if (f.asset_id) perAsset.set(f.asset_id, (perAsset.get(f.asset_id) ?? 0) + 1)
    }
    const candidates = [...perAsset.entries()]
      .sort((x, y) => y[1] - x[1])
      .slice(0, 5)
      .map(([id]) => ({ id }))
    // The CI seed always has findings on assets: an empty list is a failure, not a skip.
    expect(candidates.length, 'the findings list names no asset').toBeGreaterThan(0)

    // Step 2: open findings with the asset filter; the list request must
    // carry it to the API.
    let assetId = ''
    let findings: Array<{ asset_id: string }> = []
    for (const candidate of candidates) {
      const findingsRes = page.waitForResponse(
        (r) => {
          const u = new URL(r.url())
          return isFindingsList(u) && u.searchParams.get('asset_id') === candidate.id
        },
        { timeout: 30_000 }
      )
      // The default list leaves informational findings out while the asset's
      // finding_count includes them, so an asset with only informational
      // findings would come back empty: ask for them, this test is about assetId.
      await page.goto(`/findings?assetId=${candidate.id}&informational=true`)
      const res = await findingsRes
      expect(res.ok()).toBeTruthy()
      const rows = ((await res.json()) as { data?: Array<{ asset_id: string }> }).data ?? []
      // Whatever comes back must belong to the asset, even when it is empty.
      expect(rows.every((f) => f.asset_id === candidate.id)).toBeTruthy()
      if (rows.length > 0) {
        assetId = candidate.id
        findings = rows
        break
      }
    }
    expect(assetId, 'no candidate asset returned findings from the filtered list').not.toBe('')

    // Step 3: the URL must still carry the filter. The page rewrites the old
    // `assetId` link parameter to the canonical `asset_id`, so a shared old
    // link keeps its filter.
    await expect(page).toHaveURL(new RegExp(`[?&]asset_id=${assetId}(&|$)`))
    expect(page.url()).not.toContain('assetId=')

    // Step 4: only this asset's findings come back, and the table shows them.
    expect(findings.length).toBeGreaterThan(0)
    expect(findings.every((f) => f.asset_id === assetId)).toBeTruthy()
    await expect(page.getByRole('table').first()).toBeVisible({ timeout: 15_000 })
  })

  // TODO: Regression assertion for "summary count != filtered count" bug.
  // This requires:
  //   - data-testid hooks on the severity summary cards (e.g.
  //     data-testid="finding-summary-critical")
  //   - data-testid="findings-table-row" on each table row
  //   - Then assert: summary["critical"] === count(rows where severity=critical)
  // Add the hooks first, then enable the assertion in this file.
})
