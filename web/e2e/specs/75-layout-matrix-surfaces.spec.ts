import { test, expect, type Page } from '@playwright/test'
import { findMatrixBreaks } from '../helpers/layout-matrix'

/**
 * Self-test of the layout matrix's page anatomy and content-surface detectors
 * (helpers/layout-matrix.ts), from the UI audits of 2026-11-28:
 *   - headerTextAction: a text button among a phone page header's actions;
 *   - tileAtRest: a metric tile highlighted while no filter is applied;
 *   - zeroCaption: a tile reading 0 over "Failed scans";
 *   - rawValue / barePronoun: "true" or a bare "You" printed as a fact;
 *   - dottedLink: a dotted underline used as a hint;
 *   - titleCutByBadge: a card title cut beside its state badge;
 *   - switchLabelGap: a settings switch a line away from its name.
 * Each flags its defect and stays quiet for the right layout.
 */

const doc = (body: string) =>
  `<!doctype html><html><body style="margin:0;font:14px/20px sans-serif">${body}</body></html>`

async function at(p: Page, width: number, body: string, scope?: string) {
  await p.setViewportSize({ width, height: 900 })
  await p.setContent(doc(body))
  return findMatrixBreaks(p, scope ? { scope } : {})
}

const header = (actions: string) =>
  `<main><div data-slot="page-header" style="display:flex;justify-content:space-between;align-items:center;gap:8px;padding:0 16px">
    <h1 style="margin:0;font-size:20px">Scans</h1>
    <div data-slot="page-header-actions" style="display:flex;gap:8px">${actions}</div>
  </div></main>`

test.describe('layout matrix detector: phone page header actions', { tag: ['@shell'] }, () => {
  const text = '<button style="height:36px;padding:0 12px;white-space:nowrap">New scan</button>'

  test('flags a text button in the phone header', async ({ page }) => {
    const found = await at(page, 390, header(text))
    expect(found.headerTextAction.join('\n')).toMatch(/text button "New scan" \d+px wide/)
  })

  test('is quiet for icon squares, a choice trigger and a desktop header', async ({ page }) => {
    const icons = `<button aria-label="New scan" style="width:36px;height:36px"><svg width="16" height="16"></svg></button>
      <button role="combobox" style="height:36px;padding:0 12px">Last 30 days</button>`
    expect((await at(page, 390, header(icons))).headerTextAction).toEqual([])
    expect((await at(page, 1440, header(text))).headerTextAction).toEqual([])
  })
})

const strip = (tileStyle: string, value: string, detail: string) =>
  `<main><div data-slot="metric-strip" style="display:flex;gap:8px;padding:8px">
    <a href="?status=failed" data-slot="metric-tile" style="display:block;width:180px;padding:8px;${tileStyle}">
      <span data-slot="metric-label">Scans</span>
      <span data-slot="metric-value" style="display:block">${value}</span>
      <span data-slot="metric-detail">${detail}</span>
    </a>
  </div></main>`

test.describe('layout matrix detector: metric tiles', { tag: ['@shell'] }, () => {
  test('flags a tile highlighted with no filter in the address', async ({ page }) => {
    const found = await at(page, 1440, strip('background:#e8eefc', '12', 'this week'))
    expect(found.tileAtRest.join('\n')).toMatch(/tile "Scans" highlighted with no filter/)
  })

  test('is quiet for a tile at rest, and for a highlighted tile with its filter applied', async ({
    page,
  }) => {
    expect((await at(page, 1440, strip('', '12', 'this week'))).tileAtRest).toEqual([])
    await page.route('http://fixture.test/**', (r) =>
      r.fulfill({ contentType: 'text/html', body: doc(strip('background:#e8eefc', '3', 'failed')) })
    )
    await page.goto('http://fixture.test/scans?status=failed')
    expect((await findMatrixBreaks(page)).tileAtRest).toEqual([])
  })

  test('flags a 0 over a caption that names a failure', async ({ page }) => {
    const found = await at(page, 1440, strip('', '0', 'Failed scans'))
    expect(found.zeroCaption.join('\n')).toMatch(
      /tile "Scans" reads 0 with the caption "Failed scans"/
    )
  })

  test('is quiet for "No failed scans", a count, and a calm caption', async ({ page }) => {
    for (const [v, d] of [
      ['0', 'No failed scans'],
      ['3', 'Failed scans'],
      ['0', 'this week'],
    ])
      expect((await at(page, 1440, strip('', v, d))).zeroCaption).toEqual([])
  })
})

test.describe('layout matrix detector: raw values and bare pronouns', { tag: ['@shell'] }, () => {
  test('flags "true" printed as a fact and a bare "You" on a card', async ({ page }) => {
    const found = await at(
      page,
      1440,
      `<main><div data-slot="card"><dl><dt>Verified</dt><dd>true</dd></dl><p>You</p></div></main>`
    )
    expect(found.rawValue.join('\n')).toMatch(/"true" printed raw/)
    expect(found.barePronoun.join('\n')).toMatch(/"You" with no label/)
  })

  test('is quiet for words, code, a sentence and a table cell', async ({ page }) => {
    const found = await at(
      page,
      1440,
      `<main><div data-slot="card"><dl><dt>Verified</dt><dd>Yes</dd></dl>
        <p>Set <code>true</code> to enable it.</p><p>Assigned to you</p>
        <table><tbody><tr><td>You</td></tr></tbody></table></div></main>`
    )
    expect(found.rawValue).toEqual([])
    expect(found.barePronoun).toEqual([])
  })
})

test.describe('layout matrix detector: dotted underline', { tag: ['@shell'] }, () => {
  test('flags a dotted underline and a dotted bottom border on inline text', async ({ page }) => {
    const found = await at(
      page,
      1440,
      `<main><p>Due by <span style="text-decoration:underline dotted">SLA</span> and
        <span style="border-bottom:1px dotted">risk</span></p></main>`
    )
    expect(found.dottedLink.join('\n')).toMatch(/"SLA"/)
    expect(found.dottedLink.join('\n')).toMatch(/"risk"/)
  })

  test('is quiet for a solid link underline', async ({ page }) => {
    const found = await at(
      page,
      1440,
      `<main><p>Due by <a href="/sla" style="text-decoration:underline">SLA</a></p></main>`
    )
    expect(found.dottedLink).toEqual([])
  })
})

const card = (titleStyle: string, headStyle = '') =>
  `<main style="width:320px"><div data-slot="queue-card-head" style="display:flex;gap:8px;align-items:center;${headStyle}">
    <div data-slot="queue-card-title" style="min-width:0;flex:1 1 auto">
      <span style="display:block;${titleStyle}">Remote code execution in the payment gateway login form</span>
    </div>
    <span data-slot="queue-card-state" style="flex:none;padding:0 6px;border:1px solid #ccc">In review</span>
  </div></main>`

test.describe('layout matrix detector: card title cut by its badge', { tag: ['@shell'] }, () => {
  test('flags a title cut by an ellipsis beside the badge', async ({ page }) => {
    const found = await at(
      page,
      390,
      card('white-space:nowrap;overflow:hidden;text-overflow:ellipsis')
    )
    expect(found.titleCutByBadge.join('\n')).toMatch(/cut beside its badge "In review"/)
  })

  test('is quiet for a title that wraps, and for a badge on its own line', async ({ page }) => {
    expect((await at(page, 390, card(''))).titleCutByBadge).toEqual([])
    const below = card(
      'white-space:nowrap;overflow:hidden;text-overflow:ellipsis',
      'flex-wrap:wrap'
    ).replace('flex:1 1 auto', 'flex:1 1 100%')
    expect((await at(page, 390, below)).titleCutByBadge).toEqual([])
  })
})

const setting = (rowStyle: string) =>
  `<main style="width:600px"><div style="${rowStyle}">
    <div><label for="notify">Notify the owner</label><p style="margin:4px 0 0">When a finding is assigned.</p></div>
    <button id="notify" role="switch" data-slot="switch" style="width:36px;height:20px;flex:none"></button>
  </div></main>`

test.describe('layout matrix detector: switch level with its label', { tag: ['@shell'] }, () => {
  test('flags a switch under its label and description', async ({ page }) => {
    const found = await at(page, 1440, setting('display:flex;flex-direction:column;gap:8px'))
    expect(found.switchLabelGap.join('\n')).toMatch(
      /switch -?\d+px off its label "Notify the owner"/
    )
  })

  test('is quiet for a switch on its label line', async ({ page }) => {
    const found = await at(
      page,
      1440,
      setting('display:flex;align-items:flex-start;justify-content:space-between;gap:8px')
    )
    expect(found.switchLabelGap).toEqual([])
  })
})

const icon =
  '<svg width="16" height="16" aria-hidden="true" style="position:absolute;left:10px;top:10px"><circle cx="8" cy="8" r="6"/></svg>'
const search = `<div data-slot="list-search" style="position:relative;display:flex;align-items:center">${icon}
  <input data-slot="list-search-input" aria-label="Search domains" placeholder="Search domains" style="height:36px;width:240px;padding-left:32px"></div>`

test.describe('layout matrix detector: fields on a list', { tag: ['@shell'] }, () => {
  test('flags an unlabelled add field above the list search', async ({ page }) => {
    const found = await at(
      page,
      1440,
      `<main><form style="display:flex;gap:8px"><input aria-label="Domain to prove" placeholder="example.com" style="height:36px;width:400px"><button>Prove a domain</button></form>
        <div data-slot="list-toolbar" style="display:flex;gap:8px;margin-top:8px">${search}<button>Display</button></div></main>`
    )
    expect(found.unlabelledField.join('\n')).toMatch(/field "Domain to prove" has no visible label/)
    expect(found.toolbarFields).toEqual([])
  })

  test('flags a second text field in one list toolbar', async ({ page }) => {
    const found = await at(
      page,
      1440,
      `<main><div data-slot="list-toolbar" style="display:flex;gap:8px">${search}
        <label for="add">Domain</label><input id="add" style="height:36px;width:200px"></div></main>`
    )
    expect(found.toolbarFields.join('\n')).toMatch(/2 text fields in one list toolbar/)
  })

  test('flags a field named only by a placeholder or a hidden label', async ({ page }) => {
    const found = await at(
      page,
      1440,
      `<main><input placeholder="Tag name" style="height:36px">
        <label for="x" style="position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)">Name</label><input id="x" style="height:36px"></main>`
    )
    expect(found.unlabelledField).toHaveLength(2)
  })

  test('is quiet for the list search, labelled fields and read-only values', async ({ page }) => {
    const found = await at(
      page,
      1440,
      `<main><div data-slot="list-toolbar" style="display:flex;gap:8px">${search}<button>Display</button></div>
        <label for="d">Domain</label><input id="d" style="height:36px">
        <label>Notes <textarea style="height:60px"></textarea></label>
        <span id="lbl">Host</span><input aria-labelledby="lbl" style="height:36px">
        <input readonly value="_openctem-proof.example.com" aria-label="Host" style="height:36px">
        <input type="checkbox" aria-label="Select row"></main>`
    )
    expect(found.unlabelledField).toEqual([])
    expect(found.toolbarFields).toEqual([])
  })

  test('an icon beside a field, not inside it, does not make it a search box', async ({ page }) => {
    const found = await at(
      page,
      1440,
      `<main><div style="display:flex;gap:8px"><svg width="16" height="16" aria-hidden="true"></svg><input aria-label="Domain to prove" style="height:36px"></div></main>`
    )
    expect(found.unlabelledField.join('\n')).toMatch(/field "Domain to prove" has no visible label/)
  })

  test('a command palette input (borderless, its row draws the field) is a search box', async ({
    page,
  }) => {
    const found = await at(
      page,
      1440,
      `<main><div style="display:flex;align-items:center;gap:8px;height:36px;border-bottom:1px solid #ccc;padding:0 12px">
        <svg width="16" height="16" aria-hidden="true"></svg>
        <input data-slot="command-input" aria-label="Search filters" style="border:0;height:36px;flex:1"></div></main>`
    )
    expect(found.unlabelledField).toEqual([])
  })

  test('a search field without its icon is not a search box', async ({ page }) => {
    const found = await at(
      page,
      1440,
      `<main><input type="search" aria-label="Search" style="height:36px"></main>`
    )
    expect(found.unlabelledField.join('\n')).toMatch(/field "Search" has no visible label/)
  })
})
