import { test, expect, type Page } from '@playwright/test'
import { findMatrixBreaks } from '../helpers/layout-matrix'

/**
 * Self-test of the layout matrix's table-row detectors
 * (helpers/layout-matrix.ts), from the owner's report on /assets
 * (2026-11-30): the Labels cell stacked "HSTS", "Nginx", "+2" and
 * "Add label" onto four lines, cut "Google Tag M" at the column edge with no
 * ellipsis, and Service facts left 250 px blank before Open findings.
 *   - rowWrap: chips of one cell on several lines, or a row taller than the
 *     table's usual row;
 *   - chipCut: a chip past the edge of the cell that clips it;
 *   - columnDeadRoom: a content-sized column whose content uses under 40 %
 *     of its width on every row.
 * Each flags its defect and stays quiet for the right layout.
 */

const chip = (text: string, style = '') =>
  `<span data-slot="tag" style="display:inline-flex;align-items:center;height:22px;padding:0 8px;border:1px solid #ccc;border-radius:999px;white-space:nowrap;font-size:12px;${style}">${text}</span>`

/** One DataTable-like table: rows of [name, cell html], a column width for the second cell. */
function table(rows: [string, string][], { width = 160, content = false, cellStyle = '' } = {}) {
  const body = rows
    .map(
      ([name, cell], i) =>
        `<tr data-row-id="r${i}" style="height:40px">
          <td data-column-id="name" data-column-kind="name" style="width:200px;padding:0 12px">${name}</td>
          <td data-column-id="tags" data-column-kind="tags" style="width:${width}px;max-width:${width}px;padding:0 6px;${cellStyle}">${cell}</td>
        </tr>`
    )
    .join('')
  return `<div ${content ? 'data-column-sizing="content"' : ''}>
    <div data-slot="table-container">
      <table style="table-layout:fixed;border-collapse:collapse;width:${212 + width + 12}px">
        <thead><tr>
          <th data-column-id="name" data-column-kind="name" style="width:200px;padding:0 12px;text-align:start">Name</th>
          <th data-column-id="tags" data-column-kind="tags" style="width:${width}px;padding:0 6px;text-align:start">Labels</th>
        </tr></thead>
        <tbody>${body}</tbody>
      </table>
    </div>
  </div>`
}

async function at(p: Page, body: string) {
  await p.setViewportSize({ width: 1440, height: 900 })
  await p.setContent(
    `<!doctype html><html><body style="margin:0;font:14px sans-serif"><main style="padding:16px">${body}</main></body></html>`
  )
  return findMatrixBreaks(p)
}

const wrapped = `<div style="display:flex;flex-wrap:wrap;gap:4px">${chip('HSTS')}${chip('Nginx')}${chip('+2')}${chip('Add label')}</div>`
const oneLine = `<div style="display:flex;flex-wrap:nowrap;gap:4px;overflow:hidden">${chip('HSTS')}${chip('+3')}</div>`

test.describe('layout matrix detector: table rows', { tag: ['@shell'] }, () => {
  test('flags a cell whose chips wrap onto several lines', async ({ page }) => {
    const found = await at(
      page,
      table([
        ['example.com', wrapped],
        ['a.example.com', oneLine],
      ])
    )
    expect(found.rowWrap.join('\n')).toMatch(/Labels of "example\.com": chips on \d lines/)
    expect(found.rowWrap.join('\n')).toMatch(
      /row "example\.com" is \d+px tall, the table's rows 40px/
    )
  })

  test('is quiet for chips on one line folded into "+N"', async ({ page }) => {
    const found = await at(
      page,
      table([
        ['example.com', oneLine],
        ['a.example.com', oneLine],
      ])
    )
    expect(found.rowWrap).toEqual([])
    expect(found.chipCut).toEqual([])
  })

  test('flags a chip cut at the cell edge with no ellipsis', async ({ page }) => {
    const cut = `<div style="display:flex;flex-wrap:nowrap;gap:4px">${chip('Elementor:3.2')}${chip('Google Tag Manager')}</div>`
    const found = await at(
      page,
      table(
        [
          ['example.com', cut],
          ['a.example.com', oneLine],
        ],
        { cellStyle: 'overflow:hidden' }
      )
    )
    expect(found.chipCut.join('\n')).toMatch(
      /chip "Google Tag Manager" in Labels of "example\.com": \d+px past its cell's edge/
    )
  })

  test('is quiet for a chip that ends in an ellipsis inside its cap', async ({ page }) => {
    const capped = `<div style="display:flex;flex-wrap:nowrap;gap:4px;overflow:hidden">${chip(
      '<span style="min-width:0;overflow:hidden;text-overflow:ellipsis">Google Tag Manager 2.0 for websites</span>',
      'max-width:120px'
    )}</div>`
    const found = await at(
      page,
      table([
        ['example.com', capped],
        ['a.example.com', oneLine],
      ])
    )
    expect(found.chipCut).toEqual([])
  })

  test('flags a content-sized column far wider than what it holds', async ({ page }) => {
    const found = await at(
      page,
      table(
        [
          ['example.com', chip('HSTS')],
          ['a.example.com', chip('Nginx')],
        ],
        {
          width: 420,
          content: true,
        }
      )
    )
    expect(found.columnDeadRoom.join('\n')).toMatch(
      /column "Labels" is 4\d\dpx wide, its content \d+px/
    )
  })

  test('is quiet for a title column held at its floor with short names', async ({ page }) => {
    const p = page
    await p.setViewportSize({ width: 1440, height: 900 })
    await p.setContent(`<!doctype html><html><body style="margin:0;font:14px sans-serif"><main style="padding:16px"><div data-column-sizing="content"><div data-slot="table-container"><table style="table-layout:fixed;border-collapse:collapse;width:400px">
      <thead><tr><th data-column-id="name" data-column-kind="name" style="width:192px;padding:0 6px;text-align:start">Finding</th><th data-column-id="s" data-column-kind="status" style="width:208px">Status</th></tr></thead>
      <tbody><tr data-row-id="a" style="height:40px"><td data-column-id="name" data-column-kind="name">F 1</td><td data-column-id="s" data-column-kind="status">Open</td></tr>
      <tr data-row-id="b" style="height:40px"><td data-column-id="name" data-column-kind="name">F 2</td><td data-column-id="s" data-column-kind="status">Open</td></tr></tbody></table></div></div></main></body></html>`)
    const found = await findMatrixBreaks(p)
    expect(found.columnDeadRoom.join('\n')).not.toMatch(/Finding/)
  })

  test('is quiet for a column sized to its content, and for a table not sized by content', async ({
    page,
  }) => {
    const rows: [string, string][] = [
      ['example.com', oneLine],
      ['a.example.com', oneLine],
    ]
    expect((await at(page, table(rows, { width: 120, content: true }))).columnDeadRoom).toEqual([])
    expect((await at(page, table(rows, { width: 420 }))).columnDeadRoom).toEqual([])
  })
})
