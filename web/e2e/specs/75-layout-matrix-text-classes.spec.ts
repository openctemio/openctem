import { test, expect, type Page } from '@playwright/test'
import { findMatrixBreaks } from '../helpers/layout-matrix'
import { findTextClasses } from '../helpers/text-classes'

/**
 * Self-test of the detectors in helpers/text-classes.ts, from defects the
 * 2026-12-07 UI review found by eye: the queue's decision buttons drawn over
 * "14 minutes a", the workflow canvas drawn at 6 to 8 px, a plural template
 * and a dotted key printed raw, and a blank name cell. Each flags its defect
 * and stays quiet for the layout that is right.
 */

async function at(p: Page, body: string, width = 1280) {
  await p.setViewportSize({ width, height: 900 })
  await p.setContent(
    `<!doctype html><html lang="en"><body style="margin:0;font:14px sans-serif"><main style="padding:16px">${body}</main></body></html>`
  )
  return findTextClasses(p)
}

const btn = (w: number, label: string) =>
  `<button style="width:${w}px;flex:none;height:28px;padding:0;border:1px solid #888;background:#fff">${label}</button>`

/** A queue row: name, Scanned, then the decision buttons in a 200 px column. */
function queue({
  buttons,
  scanned,
  scannedCell = '',
  ctl = 'data-column-kind="decisions"',
}: {
  buttons: string
  scanned: string
  scannedCell?: string
  ctl?: string
}) {
  return `<table style="table-layout:fixed;border-collapse:collapse;width:520px">
    <thead><tr><th data-column-id="name" style="width:200px">Name</th><th data-column-id="scanned" style="width:120px">Scanned</th><th data-column-id="decide" style="width:200px"></th></tr></thead>
    <tbody><tr data-row-id="r0" style="height:40px">
      <td data-column-id="name" data-column-kind="name" style="padding:0 6px">nightly</td>
      <td data-column-id="scanned" style="padding:0 6px;white-space:nowrap;${scannedCell}">${scanned}</td>
      <td data-column-id="decide" ${ctl} style="padding:0;position:sticky;right:0;background:#fff">
        <div style="display:flex;justify-content:flex-end">${buttons}</div>
      </td>
    </tr></tbody></table>`
}

test.describe('layout matrix detector: text classes', { tag: ['@shell'] }, () => {
  test('actionOverlap: 237 px of buttons in a 200 px column over the cell before', async ({
    page,
  }) => {
    const found = await at(
      page,
      queue({
        buttons: btn(79, 'Confirm close') + btn(79, 'Keep open') + btn(79, 'Snooze'),
        scanned: '14 minutes ago',
      })
    )
    expect(found.actionOverlap.join('\n')).toMatch(
      /Scanned of "nightly": "14 minutes ago" runs \d+px into the decisions column/
    )
  })

  test('actionOverlap: text past its own cell into a pinned actions column', async ({ page }) => {
    const found = await at(
      page,
      queue({
        buttons: btn(60, 'Open'),
        scanned: '14 minutes ago, then retried twice',
        ctl: 'data-pinned-actions=""',
      })
    )
    expect(found.actionOverlap).toHaveLength(1)
  })

  test('actionOverlap: quiet when the buttons fit and the text ends in an ellipsis', async ({
    page,
  }) => {
    const found = await at(
      page,
      queue({
        buttons: btn(75, 'Confirm') + btn(75, 'Keep'),
        scanned: '14 minutes ago, then retried twice',
        scannedCell: 'overflow:hidden;text-overflow:ellipsis',
      })
    )
    expect(found.actionOverlap).toEqual([])
  })

  test('tinyText: 14 px text under a 0.5 scale reads at 7 px', async ({ page }) => {
    const found = await at(
      page,
      `<div style="transform:scale(0.5);transform-origin:0 0"><div style="font-size:14px">Port scan step</div></div>`
    )
    expect(found.tinyText.join('\n')).toMatch(/"Port scan step" at 7\.0px \(14px, scale 0\.50\)/)
  })

  test('tinyText: quiet at 12 px, under a scale up and in a chart svg', async ({ page }) => {
    const found = await at(
      page,
      `<p style="font-size:12px">Twelve pixels</p>
       <div style="transform:scale(1.2)"><span style="font-size:11px">Scaled up</span></div>
       <svg width="200" height="40"><text x="0" y="20" font-size="9">axis tick</text></svg>`
    )
    expect(found.tinyText).toEqual([])
  })

  test('rawI18n: an ICU block, a camelCase key and a catalog key', async ({ page }) => {
    const found = await at(
      page,
      `<p>and 20 more{shared_count, plural, =0 {} other {(# on a shared edge)}}</p>
       <p>admin.versionCheck.error.fetch failed: example.com unreachable</p>
       <p>common.bootstrap.retry</p>`
    )
    expect(found.rawI18n).toHaveLength(3)
    expect(found.rawI18n.join('\n')).toMatch(/template "and 20 more\{shared_count, plural/)
    expect(found.rawI18n.join('\n')).toMatch(/key "admin\.versionCheck\.error\.fetch"/)
    expect(found.rawI18n.join('\n')).toMatch(/key "common\.bootstrap\.retry"/)
  })

  test('rawI18n: quiet on host names, versions, code and data-raw-ok', async ({ page }) => {
    const found = await at(
      page,
      `<p>api.staging.example.com answers on 443</p>
       <p>Version 1.2.3 is out. Read docs.example.com.</p>
       <code>admin.versionCheck.error</code>
       <span class="font-mono">findings.list.title</span>
       <p data-raw-ok>{count, plural, one {#} other {#}}</p>`
    )
    expect(found.rawI18n).toEqual([])
  })

  test('blankName: a name cell, a card title and a dialog title with no text', async ({ page }) => {
    const found = await at(
      page,
      `<table><tbody><tr data-row-id="r1"><td data-column-kind="name" style="width:200px;height:40px"><a href="#"> </a></td><td>Active</td></tr></tbody></table>
       <div data-slot="mobile-card-title" style="height:20px;width:200px"><span></span></div>
       <div role="dialog"><h2 data-slot="dialog-title" style="height:24px;width:200px"><span class="x" style="position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0,0,0,0)">Edit rule</span></h2></div>`
    )
    expect(found.blankName.join('\n')).toMatch(/name cell of row r1 draws no text/)
    expect(found.blankName.join('\n')).toMatch(/mobile-card-title draws no text/)
    expect(found.blankName.join('\n')).toMatch(/dialog-title draws no text/)
  })

  test('blankName: quiet for a fallback label and a title hidden on purpose', async ({ page }) => {
    const found = await at(
      page,
      `<table><tbody><tr><td data-column-kind="name" style="width:200px;height:40px"><a href="#">Untitled rule</a></td></tr></tbody></table>
       <h2 data-slot="sheet-title" style="position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0,0,0,0)">Rule details</h2>`
    )
    expect(found.blankName).toEqual([])
  })

  test('brokenTokens: an address in break-all code split inside a word', async ({ page }) => {
    const found = await at(
      page,
      `<div style="width:220px"><code style="word-break:break-all">https://app.example.com/api/v1/auth/callback/google</code></div>`
    )
    expect(found.brokenTokens.length).toBeGreaterThan(0)
  })

  test('brokenTokens: quiet for breaks after separators and a hash wider than its line', async ({
    page,
  }) => {
    const found = await at(
      page,
      `<div style="width:220px"><code style="overflow-wrap:anywhere">https://app.example.com/<wbr>api/v1/<wbr>auth/<wbr>callback/<wbr>google</code></div>
       <div style="width:160px"><code style="word-break:break-all">9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08</code></div>
       <div style="width:200px"><code>OPENCTEM_HTTPSEC_<wbr>ALLOW_PRIVATE_CIDRS</code></div>`
    )
    expect(found.brokenTokens).toEqual([])
  })

  test('ungroupedNumber: counts, sizes and durations without grouping', async ({ page }) => {
    const found = await at(
      page,
      `<table><tbody><tr><td>Assets</td><td>2147483647</td></tr></tbody></table>
       <p>8589934592.0 MB</p><p>Took 640500h</p>`
    )
    expect(found.ungroupedNumber).toHaveLength(3)
  })

  test('ungroupedNumber: quiet on grouped numbers, ids, code, fields and dates', async ({
    page,
  }) => {
    const found = await at(
      page,
      `<p>2,147,483,647 assets and 3842 findings</p>
       <p>CVE-2024-12345 on host-12345.example.com, run #12345, build v12345</p>
       <code>pid 123456</code><input value="123456" />
       <time datetime="2026-12-08">20261208</time>
       <table><tbody><tr><td data-column-kind="id">100234</td></tr></tbody></table>`
    )
    expect(found.ungroupedNumber).toEqual([])
  })

  test('findMatrixBreaks reports the text classes with the other kinds', async ({ page }) => {
    await at(page, `<p>admin.versionCheck.error</p>`)
    const found = await findMatrixBreaks(page)
    expect(found.rawI18n).toHaveLength(1)
  })
})
