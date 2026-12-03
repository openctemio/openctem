import { test, expect, type Page } from '@playwright/test'
import { findMatrixBreaks } from '../helpers/layout-matrix'

/**
 * Self-test of the layout matrix's chipOnlyOverflow detector
 * (helpers/layout-matrix.ts), from the owner's report on /assets
 * (2026-12-01): the Labels column showed only "+4" while the cell had more
 * than 300 px of room. A chip list shows as many chips as fit (the first one
 * cut to its ellipsis if need be), then "+N"; "+N" alone is right only where
 * not even a cut chip fits.
 */

const chip = (text: string) =>
  `<span data-slot="fact-chip" style="display:inline-flex;align-items:center;height:22px;padding:0 6px;border:1px solid #ccc;border-radius:6px;white-space:nowrap;flex:none">${text}</span>`

/** One Labels cell of `width` px holding `html` in a one-line chip row. */
function cell(width: number, html: string) {
  return `<div data-slot="table-container"><table style="table-layout:fixed;border-collapse:collapse;width:${200 + width}px">
<thead><tr><th data-column-id="name" data-column-kind="name" style="width:200px">Name</th><th data-column-id="labels" style="width:${width}px">Labels</th></tr></thead>
<tbody><tr data-row-id="r0" style="height:40px"><td data-column-id="name" data-column-kind="name" style="padding:0 6px">payments.example.com</td>
<td data-column-id="labels" style="padding:0 6px;overflow:hidden"><div style="display:flex;gap:4px;align-items:center">${html}</div></td></tr></tbody></table></div>`
}

async function at(p: Page, body: string) {
  await p.setViewportSize({ width: 1440, height: 900 })
  await p.setContent(
    `<!doctype html><html><body style="margin:0;font:12px sans-serif"><main style="padding:16px">${body}</main></body></html>`
  )
  return findMatrixBreaks(p)
}

test.describe('layout matrix detector: chip lists', { tag: ['@shell'] }, () => {
  test('chipOnlyOverflow flags "+N" alone beside room for a chip', async ({ page }) => {
    const found = await at(page, cell(360, chip('+4')))
    expect(found.chipOnlyOverflow.join('\n')).toMatch(
      /Labels of "payments\.example\.com": only "\+4" with \d+px free/
    )
  })

  test('is quiet when a chip shows before "+N"', async ({ page }) => {
    const found = await at(page, cell(360, `${chip('production')}${chip('+3')}`))
    expect(found.chipOnlyOverflow).toEqual([])
  })

  test('is quiet for "+N" alone in a cell with no room for a chip', async ({ page }) => {
    // 96 px: "+12" (about 34 px) leaves under 64 px, not enough for a cut chip.
    const found = await at(page, cell(96, chip('+12')))
    expect(found.chipOnlyOverflow).toEqual([])
  })

  test('is quiet for a cell of chips with no "+N"', async ({ page }) => {
    const found = await at(page, cell(360, chip('critical')))
    expect(found.chipOnlyOverflow).toEqual([])
  })

  test('chipCut flags a chip across its column edge with no clipping box (Exposures Signals)', async ({
    page,
  }) => {
    // The cell does not clip: the second pill is drawn over the next column.
    const badge = (text: string) =>
      `<span data-slot="badge" style="display:inline-flex;height:18px;padding:0 6px;border:1px solid #ccc;white-space:nowrap;flex:none">${text}</span>`
    const found = await at(
      page,
      cell(150, `${badge('Internet-facing')}${badge('Asset: Medium')}`).replace(
        'padding:0 6px;overflow:hidden',
        'padding:0 6px'
      )
    )
    expect(found.chipCut.join('\n')).toMatch(
      /chip "Asset: Medium" in Labels of "payments\.example\.com": \d+px past its column's edge/
    )
  })

  test('chipCut is quiet for whole chips inside their column', async ({ page }) => {
    const found = await at(page, cell(360, `${chip('Internet-facing')}${chip('+1')}`))
    expect(found.chipCut).toEqual([])
  })
})
