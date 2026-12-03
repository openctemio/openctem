import { test, expect, type Page } from '@playwright/test'
import { findMatrixBreaks } from '../helpers/layout-matrix'

/**
 * Self-test of the layout matrix's table-cell detectors
 * (helpers/layout-matrix.ts), from the owner's report on /scans
 * (2026-11-30): ten run dots then the success rate cut to one stroke at the
 * Recent runs column's edge, the scan type cut to "Discover +..." while
 * other columns had room to spare, and the run count far from its header.
 *   - cellClip: what a cell draws cut by a clipping box, no ellipsis;
 *   - needlessTruncation: an ellipsis at a column's edge while another
 *     column of the table leaves the missing width unused;
 *   - headerAlign: a number column whose header and values sit at
 *     different sides.
 * Each flags its defect and stays quiet for the right layout.
 */

const dot = `<svg width="10" height="10" viewBox="0 0 10 10" style="flex:none"><circle cx="5" cy="5" r="5" fill="#2a2"/></svg>`
const dots = (n: number) => Array.from({ length: n }, () => dot).join('')
/**
 * The Recent runs cell as it was: an inline-flex row of dots, then the rate,
 * both aria-hidden (the row's accessible name says it all) but drawn.
 */
const runs = (n: number, rate = '100%') =>
  `<span style="display:inline-flex;align-items:center;gap:8px;max-width:100%"><span aria-hidden="true" style="display:inline-flex;gap:2px;flex:none">${dots(n)}</span><span aria-hidden="true" style="flex:none">${rate}</span></span>`

type Col = { id: string; head: string; width: number; kind?: string; headStyle?: string }

/** One table of fixed column widths; `cells[row][col]` html, `cellStyle` per column. */
function table(cols: Col[], cells: string[][], cellStyle: Record<string, string> = {}) {
  const total = cols.reduce((s, c) => s + c.width, 0)
  const head = cols
    .map(
      (c) =>
        `<th data-column-id="${c.id}" ${c.kind ? `data-column-kind="${c.kind}"` : ''} style="width:${c.width}px;padding:0 6px;text-align:start;${c.headStyle ?? ''}">${c.head}</th>`
    )
    .join('')
  const body = cells
    .map(
      (row, r) =>
        `<tr data-row-id="r${r}" style="height:40px">${row
          .map(
            (html, i) =>
              `<td data-column-id="${cols[i].id}" ${cols[i].kind ? `data-column-kind="${cols[i].kind}"` : ''} style="width:${cols[i].width}px;max-width:${cols[i].width}px;padding:0 6px;white-space:nowrap;${cellStyle[cols[i].id] ?? ''}">${html}</td>`
          )
          .join('')}</tr>`
    )
    .join('')
  return `<div data-slot="table-container"><table style="table-layout:fixed;border-collapse:collapse;width:${total}px"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`
}

async function at(p: Page, body: string) {
  await p.setViewportSize({ width: 1440, height: 900 })
  await p.setContent(
    `<!doctype html><html><body style="margin:0;font:14px sans-serif"><main style="padding:16px">${body}</main></body></html>`
  )
  return findMatrixBreaks(p)
}

/** The DataTable's body cell: clips, and its ellipsis reaches only its own inline text. */
const CELL = 'overflow:hidden;text-overflow:ellipsis'
const ELLIPSIS = 'display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap'

test.describe('layout matrix detector: table cells', { tag: ['@shell'] }, () => {
  test('cellClip flags the run dots and rate cut bare at the cell edge', async ({ page }) => {
    const found = await at(
      page,
      table(
        [
          { id: 'name', head: 'Name', width: 200, kind: 'name' },
          { id: 'recent_runs', head: 'Recent runs', width: 136 },
        ],
        [
          ['nightly', runs(10)],
          ['weekly', runs(4)],
        ],
        { recent_runs: CELL }
      )
    )
    expect(found.cellClip.join('\n')).toMatch(
      /Recent runs of "nightly": "100%" cut \d+px at its cell's edge, no ellipsis/
    )
    expect(found.cellClip.join('\n')).not.toMatch(/weekly/)
  })

  test('cellClip flags an icon cut by a clipping box', async ({ page }) => {
    const found = await at(
      page,
      table(
        [
          { id: 'name', head: 'Name', width: 200, kind: 'name' },
          { id: 'state', head: 'State', width: 60 },
        ],
        [
          ['nightly', `<span style="display:inline-flex;gap:4px">${dots(8)}</span>`],
          ['weekly', dots(1)],
        ],
        { state: 'overflow:hidden' }
      )
    )
    expect(found.cellClip.join('\n')).toMatch(/State of "nightly": a svg cut \d+px/)
  })

  test('cellClip is quiet for text that ends in its ellipsis and for content that fits', async ({
    page,
  }) => {
    const found = await at(
      page,
      table(
        [
          { id: 'name', head: 'Name', width: 200, kind: 'name' },
          { id: 'type', head: 'Type', width: 120 },
          { id: 'recent_runs', head: 'Recent runs', width: 200 },
        ],
        [
          [
            'nightly',
            `<span style="${ELLIPSIS}">Discover and fingerprint every host</span>`,
            runs(10),
          ],
          ['weekly', 'Plain text cut by the cell itself, with its ellipsis', runs(4)],
        ],
        { type: CELL, recent_runs: CELL }
      )
    )
    expect(found.cellClip).toEqual([])
  })

  test('cellClip flags text cut by an outer box, past its own ellipsis box', async ({ page }) => {
    // The inner box ends in an ellipsis, but it is wider than the clipping
    // cell: its own end (and the ellipsis) is what the clip hides.
    const found = await at(
      page,
      table(
        [
          { id: 'name', head: 'Name', width: 200, kind: 'name' },
          { id: 'type', head: 'Type', width: 100 },
        ],
        [
          [
            'nightly',
            `<span style="display:block;width:200px;${ELLIPSIS}">Discover and fingerprint every host on the internet</span>`,
          ],
          ['weekly', 'Short'],
        ],
        { type: 'overflow:hidden' }
      )
    )
    expect(found.cellClip.join('\n')).toMatch(/Type of "nightly": "Discover and fingerprint/)
  })

  test('needlessTruncation flags an ellipsis while another column has the room', async ({
    page,
  }) => {
    const found = await at(
      page,
      table(
        [
          { id: 'name', head: 'Name', width: 420, kind: 'name' },
          { id: 'type', head: 'Type', width: 110 },
        ],
        [
          ['nightly', `<span style="${ELLIPSIS}">Discover + fingerprint</span>`],
          ['weekly', `<span style="${ELLIPSIS}">Ports</span>`],
        ]
      )
    )
    expect(found.needlessTruncation.join('\n')).toMatch(
      /Type of "nightly" cut by \d+px while Name has \d+px unused/
    )
  })

  test('needlessTruncation is quiet when the table is short of room, or the cut is a cap', async ({
    page,
  }) => {
    const tight = await at(
      page,
      table(
        [
          { id: 'name', head: 'Name', width: 110, kind: 'name' },
          { id: 'type', head: 'Type', width: 110 },
        ],
        [
          [
            `<span style="${ELLIPSIS}">nightly scan of every host</span>`,
            `<span style="${ELLIPSIS}">Discover + fingerprint</span>`,
          ],
          ['weekly', `<span style="${ELLIPSIS}">Ports</span>`],
        ]
      )
    )
    expect(tight.needlessTruncation).toEqual([])
    // A value capped by its own max-width ends before the column's edge.
    const capped = await at(
      page,
      table(
        [
          { id: 'name', head: 'Name', width: 420, kind: 'name' },
          { id: 'type', head: 'Type', width: 220 },
        ],
        [
          ['nightly', `<span style="max-width:80px;${ELLIPSIS}">Discover + fingerprint</span>`],
          ['weekly', 'Ports'],
        ]
      )
    )
    expect(capped.needlessTruncation).toEqual([])
  })

  test('headerAlign flags a number column with its header at the other side', async ({ page }) => {
    const found = await at(
      page,
      table(
        [
          { id: 'name', head: 'Name', width: 200, kind: 'name' },
          { id: 'runs', head: 'Runs', width: 200, kind: 'number' },
        ],
        [
          ['nightly', '27'],
          ['weekly', '1043'],
        ],
        { runs: 'text-align:end' }
      )
    )
    expect(found.headerAlign.join('\n')).toMatch(
      /number column "Runs": header at the start, values at the end/
    )
  })

  test('headerAlign finds a number column by its values, and is quiet when both match', async ({
    page,
  }) => {
    const plain = (cellAlign: string, headAlign: string) =>
      table(
        [
          { id: 'name', head: 'Name', width: 200 },
          { id: 'count', head: 'Count', width: 200, headStyle: `text-align:${headAlign}` },
        ],
        [
          ['nightly', '27'],
          ['weekly', '1,043'],
        ],
        { count: `text-align:${cellAlign}` }
      )
    expect((await at(page, plain('end', 'start'))).headerAlign.join('\n')).toMatch(
      /number column "Count": header at the start, values at the end/
    )
    expect((await at(page, plain('end', 'end'))).headerAlign).toEqual([])
    expect((await at(page, plain('start', 'start'))).headerAlign).toEqual([])
  })

  test('headerAlign reads a progress bar as drawn: a bar and its percent fill the column', async ({
    page,
  }) => {
    const bar = (pct: string) =>
      `<div style="display:flex;align-items:center;gap:8px"><div role="progressbar" style="flex:1;height:8px;background:#ddd"></div><span style="flex:none">${pct}</span></div>`
    const found = await at(
      page,
      table(
        [
          { id: 'name', head: 'Name', width: 200 },
          { id: 'progress', head: 'Progress', width: 200 },
        ],
        [
          ['nightly', bar('40%')],
          ['weekly', bar('100%')],
        ]
      )
    )
    expect(found.headerAlign).toEqual([])
  })

  test('headerAlign does not read two counts side by side as one number', async ({ page }) => {
    const badges = (a: string, b: string) =>
      `<span style="display:flex;gap:8px"><span>${a}</span><span>${b}</span></span>`
    const found = await at(
      page,
      table(
        [
          { id: 'name', head: 'Name', width: 200 },
          { id: 'usage', head: 'Usage', width: 200 },
        ],
        [
          ['nightly', badges('12', '840')],
          ['weekly', badges('3', '7')],
        ],
        { usage: 'text-align:end' }
      )
    )
    expect(found.headerAlign).toEqual([])
  })

  test('columnDeadRoom reads aria-hidden counts as what a cell holds', async ({ page }) => {
    // The affected-hosts cell: its counts are aria-hidden beside the cell's
    // accessible name, but drawn.
    const counts = `<span aria-label="12 confirmed, 3 likely" style="display:inline-flex;gap:12px;white-space:nowrap"><span aria-hidden="true">12 confirmed</span><span aria-hidden="true">3 likely</span></span>`
    const found = await at(
      page,
      `<div data-column-sizing="content">${table(
        [
          { id: 'name', head: 'Name', width: 200, kind: 'name' },
          { id: 'affected', head: 'Affected', width: 190, kind: 'text' },
        ],
        [
          ['CVE-2099-0201', counts],
          ['CVE-2099-0301', counts],
        ]
      )}</div>`
    )
    expect(found.columnDeadRoom).toEqual([])
  })

  test("needlessTruncation counts a header's kept sort-arrow room and a menu button as used", async ({
    page,
  }) => {
    const head = (label: string) =>
      `<button style="display:inline-flex;gap:4px;align-items:center"><span>${label}</span><svg data-slot="sort-arrow" width="14" height="14" style="opacity:0"></svg></button>`
    const menu = `<button style="width:32px;height:32px;display:inline-flex;align-items:center;justify-content:center"><svg width="16" height="16"></svg></button>`
    const found = await at(
      page,
      table(
        [
          { id: 'name', head: 'Name', width: 120, kind: 'name' },
          { id: 'when', head: head('Signals and EPSS'), width: 150 },
          { id: 'actions', head: '', width: 44, kind: 'actions' },
        ],
        [
          [`<span style="${ELLIPSIS}">Payments platform external perimeter</span>`, '7 d', menu],
          ['weekly', '2 h', menu],
        ]
      )
    )
    expect(found.needlessTruncation).toEqual([])
  })

  test('cellClip flags a line clamp kept on one line (it cuts bare)', async ({ page }) => {
    const clamp = (text: string) =>
      `<span style="display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:2;overflow:hidden;white-space:nowrap">${text}</span>`
    const found = await at(
      page,
      table(
        [
          { id: 'name', head: 'Name', width: 200, kind: 'name' },
          { id: 'scopes', head: 'Scopes', width: 120 },
        ],
        [
          ['cmdb', clamp('Read assets, Change assets, Read scans')],
          ['ci', clamp('Read findings')],
        ]
      )
    )
    expect(found.cellClip.join('\n')).toMatch(/Scopes of "cmdb": "Read assets, Change assets/)
  })

  test('needlessTruncation leaves out a few px of measuring gap', async ({ page }) => {
    // The Type column misses a few px; the Date column has 12 px over: the
    // gap a column's measuring leaves, not room to give.
    const found = await at(
      page,
      table(
        [
          { id: 'name', head: 'Name', width: 72, kind: 'name' },
          { id: 'type', head: 'Type', width: 150 },
          { id: 'date', head: 'Date', width: 112 },
        ],
        [
          ['nightly', `<span style="${ELLIPSIS}">Discover + fingerprints</span>`, 'Nov 30, 2026'],
          ['weekly', 'Ports', 'Nov 29, 2026'],
        ]
      )
    )
    expect(found.needlessTruncation).toEqual([])
  })

  test('the detectors read role=table lists too', async ({ page }) => {
    const row = (name: string, cell: string) =>
      `<div role="row" style="display:grid;grid-template-columns:200px 120px;height:40px;align-items:center"><div role="cell">${name}</div><div role="cell" style="overflow:hidden;white-space:nowrap">${cell}</div></div>`
    const found = await at(
      page,
      `<div role="table" style="width:320px"><div role="row" style="display:grid;grid-template-columns:200px 120px"><div role="columnheader">Name</div><div role="columnheader">Recent runs</div></div>${row('nightly', runs(10))}${row('weekly', runs(2))}</div>`
    )
    expect(found.cellClip.join('\n')).toMatch(/Recent runs of "nightly": "100%" cut/)
  })

  // D6 (2026-12-03, /scans): a type cut to "E..." beside a 435 px name. The
  // name is the column that gives way first, down to 240 px.
  const sized = (html: string) => `<div data-column-sizing="content">${html}</div>`
  const LONG_NAME = `<span style="${ELLIPSIS}">Payments platform external perimeter: every production hostname of the checkout service</span>`

  test('cutBesideName flags a cut cell while the name column is wider than its readable width', async ({
    page,
  }) => {
    const found = await at(
      page,
      sized(
        table(
          [
            { id: 'name', head: 'Name', width: 435, kind: 'name' },
            { id: 'type', head: 'Type', width: 96, kind: 'text' },
          ],
          [
            [LONG_NAME, `<span style="${ELLIPSIS}">External workflow</span>`],
            [LONG_NAME, `<span style="${ELLIPSIS}">Ports</span>`],
          ]
        )
      )
    )
    expect(found.cutBesideName.join('\n')).toMatch(
      /Type of ".*" cut by \d+px while the name column is 4\d\dpx \(\d+px over 240\)/
    )
    // The name itself is full: the existing needlessTruncation sees no room.
    expect(found.needlessTruncation).toEqual([])
  })

  test('cutBesideName is quiet at the name comfort, beside a cap, or off a content-sized table', async ({
    page,
  }) => {
    const cols = (name: number) => [
      { id: 'name', head: 'Name', width: name, kind: 'name' },
      { id: 'type', head: 'Type', width: 96, kind: 'text' },
    ]
    const cut = [[LONG_NAME, `<span style="${ELLIPSIS}">External workflow</span>`]]
    // The name is at its readable width: the frame is short, the cut is fair.
    expect((await at(page, sized(table(cols(240), cut)))).cutBesideName).toEqual([])
    // Not a content-sized table: its widths are the page's.
    expect((await at(page, table(cols(435), cut))).cutBesideName).toEqual([])
    // Cut by its own cap (a 40 px box inside a wide cell), not by the column.
    const capped = [
      [LONG_NAME, `<span style="${ELLIPSIS};max-width:40px">External workflow</span>`],
    ]
    expect((await at(page, sized(table(cols(435), capped)))).cutBesideName).toEqual([])
  })
})
