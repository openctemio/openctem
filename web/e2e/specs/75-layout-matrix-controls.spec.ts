import { test, expect, type Page } from '@playwright/test'
import { findMatrixBreaks, findMenuDeadRoom } from '../helpers/layout-matrix'
import { probeRowMix } from '../helpers/page-anatomy'

/**
 * Self-test of the layout matrix's control-shape detectors
 * (helpers/layout-matrix.ts), from the owner reports of 2026-11-27:
 *   - deadSpace: a filter token "Target: All" in a box sized for its longest
 *     value, its chevron mid-way with empty room after it;
 *   - floatingAction: the "Validate" action of a 1500 px "Waiting for you" row
 *     standing in the middle of the row;
 *   - tallControl: a channel select whose value wrapped onto three lines beside
 *     32 px buttons;
 *   - pastEdge: a toolbar's "Refresh" and "Display" cut at the window's edge;
 *   - sizeMismatch (probeRowMix with fonts): a repository's Findings toolbar
 *     whose filter triggers were taller, or set in another size, than the
 *     search beside them ("các button cái to cái nhỏ").
 * Each flags its defect and stays quiet for the right layout.
 */

const doc = (body: string) =>
  `<!doctype html><html><body style="margin:0;font:14px sans-serif">${body}</body></html>`

async function at(p: Page, width: number, body: string) {
  await p.setViewportSize({ width, height: 900 })
  await p.setContent(doc(body))
  return findMatrixBreaks(p)
}

const chevron = '<svg width="16" height="16" style="flex:none"></svg>'
const token = (style: string, inner: string) =>
  `<main style="width:900px"><div style="display:flex;gap:8px">
    <button role="combobox" style="display:inline-flex;align-items:center;gap:6px;padding:0 8px 0 12px;height:32px;border:1px solid #ccc;${style}">${inner}</button>
    <button style="height:32px">Refresh</button>
  </div></main>`

test.describe('layout matrix detector: dead space in a control', { tag: ['@shell'] }, () => {
  test('flags a chevron far from the control end', async ({ page }) => {
    const found = await at(
      page,
      1440,
      token('width:240px;justify-content:flex-start', `<span>Target: All</span>${chevron}`)
    )
    expect(found.deadSpace.join('\n')).toMatch(/trailing icon \d+px from the end of "Target: All"/)
  })

  test('flags empty room between the text and a chevron pinned to the end', async ({ page }) => {
    const found = await at(
      page,
      1440,
      token(
        'width:240px;justify-content:space-between',
        `<span>Target: All</span>${chevron}`
      ).replace('role="combobox" ', 'aria-haspopup="menu" ')
    )
    expect(found.deadSpace.join('\n')).toMatch(/px of empty room before the trailing icon/)
  })

  test('flags a token group whose empty clear-button room follows the chevron', async ({
    page,
  }) => {
    const found = await at(
      page,
      1440,
      `<main style="width:900px"><div style="display:flex;gap:8px">
        <div data-slot="filter-select" style="display:inline-flex;align-items:center;border:1px solid #ccc;height:32px">
          <button style="display:inline-flex;align-items:center;gap:6px;padding:0 8px 0 12px;border:0;background:none">
            <span>Target: All</span>${chevron}</button>
          <span aria-hidden="true" style="width:32px;height:32px;margin-right:4px"></span>
        </div></div></main>`
    )
    expect(found.deadSpace.join('\n')).toMatch(/trailing icon \d+px from the end of "Target: All"/)
  })

  test('is quiet for a button whose icon leads its text', async ({ page }) => {
    const found = await at(
      page,
      1440,
      `<main style="width:900px"><div style="display:flex">
        <button style="display:inline-flex;gap:6px;align-items:center;padding:0 12px">${chevron}<span>Display</span></button>
        </div></main>`
    )
    expect(found.deadSpace).toEqual([])
  })

  test('is quiet for a token that hugs its content', async ({ page }) => {
    const found = await at(page, 1440, token('', `<span>Target: All</span>${chevron}`))
    expect(found.deadSpace).toEqual([])
  })

  test('is quiet for a select field given a width, its chevron at its end', async ({ page }) => {
    const found = await at(
      page,
      1440,
      token('width:240px;justify-content:space-between', `<span>Open</span>${chevron}`)
    )
    expect(found.deadSpace).toEqual([])
  })

  test('is quiet for a held width and for a field filling its column', async ({ page }) => {
    const held = await at(
      page,
      1440,
      `<main style="width:900px"><div style="display:flex" data-hold-width="true">
        <button style="display:flex;justify-content:space-between;width:240px;padding:0 8px">
          <span>Practice: All</span>${chevron}</button></div></main>`
    )
    expect(held.deadSpace).toEqual([])
    const field = await at(
      page,
      1440,
      `<main style="width:900px"><form style="width:400px"><label>Channel</label>
        <button role="combobox" style="display:flex;justify-content:space-between;width:100%;padding:0 8px">
          <span>Ops</span>${chevron}</button></form></main>`
    )
    expect(field.deadSpace).toEqual([])
  })
})

const queueRow = (cols: string) => `<main style="width:1500px"><ul style="padding:0;margin:0">
  <li style="display:grid;grid-template-columns:${cols};align-items:center;gap:12px;padding:12px 16px">
    <span>1</span>
    <span><b>Fixes waiting for validation</b><br>Marked fixed; no re-check has confirmed it yet.</span>
    <a data-slot="button" href="/x" style="justify-self:end;padding:4px 10px;border:1px solid">Validate</a>
  </li></ul></main>`

test.describe('layout matrix detector: floating row action', { tag: ['@shell'] }, () => {
  test('flags an action that stops mid-row', async ({ page }) => {
    const found = await at(page, 1920, queueRow('56px minmax(0,32rem) auto; justify-content:start'))
    expect(found.floatingAction.join('\n')).toMatch(/action "Validate" floats \d+px short/)
  })

  test("is quiet for an action at the row's end", async ({ page }) => {
    const found = await at(page, 1920, queueRow('56px minmax(0,1fr) auto'))
    expect(found.floatingAction).toEqual([])
  })
})

const toolbar = (valueStyle: string) => `<main style="width:900px">
  <div style="display:flex;flex-wrap:wrap;gap:8px;align-items:flex-start">
    <button data-slot="select-trigger" style="width:160px;min-height:32px;display:flex;align-items:center;justify-content:space-between;padding:0 8px">
      <span style="${valueStyle}">Product security channel for the platform</span>${chevron}</button>
    <button data-slot="button" style="height:32px">Refresh</button>
    <button data-slot="button" style="height:32px">Display</button>
  </div></main>`

test.describe('layout matrix detector: control taller than its row', { tag: ['@shell'] }, () => {
  test('flags a select whose value wraps onto several lines', async ({ page }) => {
    const found = await at(page, 1440, toolbar('min-width:0;overflow-wrap:anywhere'))
    expect(found.tallControl.join('\n')).toMatch(/is \d+px tall beside 32px controls/)
  })

  test('does not measure a control against text links drawn as buttons', async ({ page }) => {
    const found = await at(
      page,
      1440,
      `<main style="width:900px"><div style="display:flex;gap:8px;align-items:center">
        <a data-slot="button" data-variant="link" href="/a" style="height:16px">Open</a>
        <button data-slot="button" style="height:32px">Logs</button></div></main>`
    )
    expect(found.tallControl).toEqual([])
  })

  test('is quiet for a one-line value with an ellipsis', async ({ page }) => {
    const found = await at(
      page,
      1440,
      toolbar('min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis')
    )
    expect(found.tallControl).toEqual([])
  })
})

const shell = (row: string) => `<div style="display:flex;width:100vw;overflow:clip">
  <aside style="width:240px;flex:none">Nav</aside>
  <main id="content" style="flex:1;min-width:0;overflow-y:auto;height:100vh">${row}</main></div>`

test.describe('layout matrix detector: control past the edge', { tag: ['@shell'] }, () => {
  test('flags toolbar buttons cut by the window edge', async ({ page }) => {
    const found = await at(
      page,
      1024,
      shell(`<div style="display:flex;gap:8px;width:900px">
        <button style="width:720px;flex:none">Channel</button>
        <button style="flex:none">Refresh</button><button style="flex:none">Display</button></div>`)
    )
    expect(found.pastEdge.join('\n')).toMatch(
      /control "Display" \d+px past the (window|page column)/
    )
  })

  test('is quiet for a toolbar that wraps', async ({ page }) => {
    const found = await at(
      page,
      1024,
      shell(`<div style="display:flex;flex-wrap:wrap;gap:8px">
        <button style="width:600px">Channel</button><button>Refresh</button><button>Display</button></div>`)
    )
    expect(found.pastEdge).toEqual([])
  })

  test('is quiet for a table column out of view in its scroller', async ({ page }) => {
    const found = await at(
      page,
      1024,
      shell(`<div data-slot="table-container" style="overflow:auto;width:500px"><table><tr>
        <td style="min-width:900px">Name</td><td><button>Open</button></td></tr></table></div>`)
    )
    expect(found.pastEdge).toEqual([])
  })
})

const row = (a: string, b: string) => `<main style="width:900px">
  <div data-slot="list-toolbar" style="display:flex;gap:8px;align-items:center">
    <input placeholder="Search" style="height:32px;font-size:14px;box-sizing:border-box">
    <button data-slot="button" style="${a}">All severities</button>
    <button data-slot="button" style="${b}">All statuses</button>
  </div></main>`

test.describe('layout matrix detector: sizes in one row', { tag: ['@shell'] }, () => {
  test('leaves a fact list out: a long value goes under its label', async ({ page }) => {
    await page.setViewportSize({ width: 1024, height: 900 })
    await page.setContent(
      doc(`<main style="width:700px"><dl style="display:grid;grid-template-columns:1fr 1fr;gap:8px">
        <div><dt>Assignee</dt><dd style="margin:0"><button data-slot="button" style="height:32px">Owner</button></dd></div>
        <div style="display:flex;gap:8px"><dt>Watchers</dt><dd style="margin:0"><button data-slot="button" style="height:32px">2 watching</button></dd></div>
        </dl></main>`)
    )
    expect(await probeRowMix(page, { fonts: true })).toEqual([])
  })

  const size = (p: Parameters<typeof probeRowMix>[0]) => probeRowMix(p, { fonts: true })
  const doc32 = 'height:32px;font-size:14px'

  test('flags a control taller than its neighbours', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.setContent(doc(row(doc32, 'height:44px;font-size:14px')))
    expect((await size(page)).length).toBe(1)
  })

  test('flags buttons of one height in different text sizes', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.setContent(doc(row(doc32, 'height:32px;font-size:12px')))
    const mixed = await size(page)
    expect(mixed.length).toBe(1)
    expect(mixed[0].controls.map((c) => c.font)).toContain(12)
  })

  test('is quiet for one height and one text size', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.setContent(doc(row(doc32, doc32)))
    expect(await size(page)).toEqual([])
  })

  test('does not compare the text size of an icon-only button', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.setContent(
      doc(`<main style="width:900px"><header style="display:flex;gap:8px">
        <button data-slot="button" style="height:32px;font-size:13px">Search the console</button>
        <button data-slot="button" aria-label="Full screen" style="height:32px;width:32px;font-size:14px"><svg width="16" height="16"></svg></button>
        <button data-slot="button" style="height:32px;width:32px;font-size:14px"><svg width="16" height="16"></svg><span class="sr-only" style="position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0,0,0,0)">Guide</span></button>
        <a data-slot="button" href="/g" style="display:inline-flex;height:32px;font-size:0"><svg width="16" height="16"></svg>CI guide</a>
        </header></main>`)
    )
    expect(await size(page)).toEqual([])
  })

  test('reads the text size of what a control shows, not its outer box', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.setContent(
      doc(`<main style="width:900px"><div data-slot="list-toolbar" style="display:flex;gap:8px">
        <div role="button" style="height:32px;font-size:16px"><span style="font-size:14px">Basic</span></div>
        <button data-slot="button" style="height:32px;font-size:14px">Add filter</button>
        <h2 style="margin:0;font-size:18px"><button style="height:32px;font-size:18px;border:1px solid">Queue</button></h2>
        </div></main>`)
    )
    expect(await size(page)).toEqual([])
  })

  test('compares a field apart from buttons (16 px field text on a phone)', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    await page.setContent(
      doc(`<main style="width:380px"><div data-slot="list-toolbar" style="display:flex;gap:8px">
        <input style="height:36px;font-size:16px;box-sizing:border-box;width:160px">
        <button data-slot="button" style="height:36px;font-size:13px">Filters</button>
        <button data-slot="button" style="height:36px;font-size:13px">Display</button></div></main>`)
    )
    expect(await size(page)).toEqual([])
  })
})

const ruled = (
  chipStyle: string
) => `<main style="width:900px"><table style="border-collapse:collapse">
  <tbody><tr style="border-bottom:1px solid #ccc;height:36px">
    <td style="padding:0 8px;height:36px;overflow:visible">
      <div style="height:20px;display:flex;flex-wrap:wrap;gap:4px">
        <span data-slot="badge" style="display:inline-block;height:20px;${chipStyle}">KEV</span>
        <span data-slot="badge" style="display:inline-block;height:20px;${chipStyle}">Ransomware</span>
      </div></td></tr>
  <tr style="height:36px"><td>Next</td></tr></tbody></table></main>`

test.describe('layout matrix detector: content crowding its row edge', { tag: ['@shell'] }, () => {
  test('flags a chip that wraps across the row bottom border', async ({ page }) => {
    // 80 px wide: the second chip wraps below the first, past the row.
    const found = await at(
      page,
      1440,
      ruled('width:70px').replace('display:flex;', 'display:flex;width:80px;')
    )
    expect(found.cellCrowd.join('\n')).toMatch(
      /chip "Ransomware" [\d.]+px past its row's bottom edge/
    )
  })

  test('is quiet for lines a line clamp hides', async ({ page }) => {
    const found = await at(
      page,
      1440,
      `<main style="width:900px"><table style="border-collapse:collapse"><tbody>
        <tr style="border-bottom:1px solid #ccc"><td style="height:40px;padding:4px 8px;width:120px">
          <div style="display:-webkit-box;-webkit-line-clamp:1;-webkit-box-orient:vertical;overflow:hidden;line-height:20px">
            A long description that wraps onto several lines in a narrow cell</div></td></tr>
        <tr><td style="padding:8px">Next</td></tr></tbody></table></main>`
    )
    expect(found.cellCrowd).toEqual([])
  })

  test('is quiet for chips on one line, centred in the row', async ({ page }) => {
    const found = await at(page, 1440, ruled('width:70px'))
    expect(found.cellCrowd).toEqual([])
  })
})

/**
 * Filter tokens (filters audit 2026-11-28). The token markup mirrors the kit
 * FilterSelect: a slot sized by the token, the token (trigger with its
 * chevron, then the clear button), and on a phone the Filters sheet that lays
 * the toolbar's tokens out as full-width fields.
 */
const ftoken = (tokenStyle: string, clearStyle: string) =>
  `<span data-slot="filter-select-slot" style="display:inline-flex">
    <div data-slot="filter-select" style="display:inline-flex;align-items:center;height:32px;border:1px solid #ccc;${tokenStyle}">
      <button aria-label="Status: Open" style="display:inline-flex;align-items:center;gap:6px;height:32px;padding:0 8px 0 12px;border:0;background:none;flex:1 1 auto">
        <span>Status:</span><span data-slot="filter-select-value">Open</span><svg width="16" height="16" style="flex:none;margin-inline-start:auto"></svg>
      </button>
      <button data-slot="filter-select-clear" aria-label="Clear Status" style="display:inline-flex;align-items:center;height:32px;border:0;background:none;margin-right:4px;flex:none;${clearStyle}">
        <svg width="16" height="16"></svg>
      </button>
    </div></span>`
const square = 'width:32px;justify-content:center'
const sheet = (token: string, slotStyle = 'display:flex;width:100%') =>
  `<div role="dialog" data-slot="filter-sheet" style="width:390px;padding:16px;box-sizing:border-box">
    <div data-slot="filter-sheet-tokens" style="display:flex;flex-direction:column;align-items:stretch">
      ${token.replace('style="display:inline-flex"', `style="${slotStyle}"`)}
    </div></div>`

test.describe('layout matrix detector: filter tokens', { tag: ['@shell'] }, () => {
  test('flags a clear mark standing far after the chevron', async ({ page }) => {
    const found = await at(
      page,
      1440,
      `<main style="width:900px"><div style="display:flex;gap:8px">${ftoken('', 'width:96px;justify-content:flex-end')}</div></main>`
    )
    expect(found.tokenDeadRoom.join('\n')).toMatch(
      /\d+px between the chevron and the clear mark of "Status: Open"/
    )
  })

  test('is quiet for a square clear button beside the chevron', async ({ page }) => {
    const found = await at(
      page,
      1440,
      `<main style="width:900px"><div style="display:flex;gap:8px">${ftoken('', square)}</div></main>`
    )
    expect(found.tokenDeadRoom).toEqual([])
    expect(found.deadSpace).toEqual([])
  })

  test('flags a sheet token that stops short of the sheet column', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    await page.setContent(doc(sheet(ftoken('', square))))
    const found = await findMatrixBreaks(page, { scope: '[role=dialog]' })
    expect(found.sheetToken.join('\n')).toMatch(
      /token "Status: Open" \d+px wide in a \d+px sheet column/
    )
  })

  test('flags a stretched sheet token whose clear mark floats (deadSpace)', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    await page.setContent(
      doc(sheet(ftoken('display:flex;width:100%', 'flex:1 1 auto;justify-content:center')))
    )
    const found = await findMatrixBreaks(page, { scope: '[role=dialog]' })
    expect(found.deadSpace.join('\n')).toMatch(/trailing icon \d+px from the end of "Status: ?Open/)
  })

  test('is quiet for a full-width sheet field with its marks at its end', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    await page.setContent(doc(sheet(ftoken('display:flex;width:100%', square))))
    const found = await findMatrixBreaks(page, { scope: '[role=dialog]' })
    expect(found.sheetToken).toEqual([])
    expect(found.deadSpace).toEqual([])
  })

  const behind = (toolbarStyle: string) =>
    `<main aria-hidden="true"><div data-slot="list-toolbar" style="display:flex;${toolbarStyle}">${ftoken('', square)}</div></main>
    ${sheet(ftoken('display:flex;width:100%', square))}`

  test('flags a filter shown in the open sheet and in the toolbar behind it', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    await page.setContent(doc(behind('')))
    const found = await findMatrixBreaks(page, { scope: '[role=dialog]' })
    expect(found.tokenTwice.join('\n')).toMatch(
      /"Status: Open" in the Filters sheet and in the toolbar/
    )
  })

  test('is quiet when the toolbar hides the tokens the sheet shows', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    await page.setContent(doc(behind('display:none')))
    const found = await findMatrixBreaks(page, { scope: '[role=dialog]' })
    expect(found.tokenTwice).toEqual([])
  })
})

test.describe('tab strip cue and bare counts (report only)', { tag: ['@shell'] }, () => {
  const tabs = Array.from(
    { length: 9 },
    (_, i) => `<a style="flex:none;padding:0 12px">Tab number ${i}</a>`
  ).join('')
  const strip = (buttons: boolean, scroll: number) => `
    <main><div data-slot="tab-strip-frame" style="position:relative;width:400px">
      <nav data-tab-strip data-scroll="${scroll}" style="display:flex;overflow-x:auto;width:400px;height:40px">${tabs}</nav>
      ${buttons ? '<button data-strip-scroll="start" style="position:absolute;left:0;top:0;width:32px;height:40px"></button><button data-strip-scroll="end" style="position:absolute;right:0;top:0;width:32px;height:40px"></button>' : ''}
    </div></main>
    <script>const n=document.querySelector('nav');n.scrollLeft=Number(n.dataset.scroll)</script>`

  test('flags a desktop tab strip cut at an edge with no scroll button', async ({ page }) => {
    await page.setViewportSize({ width: 1024, height: 800 })
    await page.setContent(doc(strip(false, 200)))
    const found = await findMatrixBreaks(page)
    expect(found.stripNoCue.join('\n')).toMatch(/hides tabs at its start with no scroll button/)
    expect(found.stripNoCue.join('\n')).toMatch(/hides tabs at its end with no scroll button/)
  })

  test('is quiet when the cut edges have their scroll buttons', async ({ page }) => {
    await page.setViewportSize({ width: 1024, height: 800 })
    await page.setContent(doc(strip(true, 200)))
    const found = await findMatrixBreaks(page)
    expect(found.stripNoCue).toEqual([])
  })

  const row = (name: string, a: string, b: string) =>
    `<li role="treeitem"><div style="display:flex;gap:8px"><span>${name}</span><span><span>${a}</span><span>${b}</span></span></div></li>`

  test('flags tree rows that end in two bare numbers', async ({ page }) => {
    await page.setViewportSize({ width: 1024, height: 800 })
    await page.setContent(
      doc(
        `<main><nav><ul role="tree" aria-label="Paths">${row('wp-admin', '0', '1')}${row('feed', '0', '2')}</ul></nav></main>`
      )
    )
    const found = await findMatrixBreaks(page)
    expect(found.bareCounts.join('\n')).toMatch(/2 row\(s\) of "Paths" end in bare numbers/)
  })

  test('is quiet when a column header names the numbers, or words do', async ({ page }) => {
    await page.setViewportSize({ width: 1024, height: 800 })
    await page.setContent(
      doc(`<main><nav><div data-slot="tree-columns">Path Endpoints Findings</div><ul role="tree" aria-label="Paths">${row('feed', '0', '2')}</ul></nav>
        <ul aria-label="Hosts">${row('web-1', '3 ports', '2 findings')}</ul></main>`)
    )
    const found = await findMatrixBreaks(page)
    expect(found.bareCounts).toEqual([])
  })
})

/**
 * controlDeadRoom (owner report 2026-12-01): the findings Group select stood
 * about 300 px wide for the one word "Group", its list as wide. A button or
 * select whose content uses under 55 % of it (24 px or more empty) fails at
 * the default desktop size, and so does an open menu wider than 1.6 times its
 * widest item.
 */
const groupTrigger = (style: string, text: string, extra = '') =>
  `<main style="width:1200px"><div style="display:flex;gap:8px;justify-content:flex-end">
    <button data-slot="select-trigger" role="combobox" aria-label="Group findings" ${extra}
      style="display:flex;align-items:center;justify-content:space-between;gap:8px;padding:0 12px;height:32px;border:1px solid #ccc;background:none;${style}">
      <svg width="16" height="16" style="flex:none"></svg><span style="flex:none">${text}</span><span style="flex:1"></span>${chevron}
    </button>
    <button style="height:32px">Refresh</button>
  </div></main>`

test.describe('layout matrix detector: control dead room', { tag: ['@shell'] }, () => {
  test('flags a toolbar select sized far past its value', async ({ page }) => {
    const found = await at(page, 1440, groupTrigger('width:300px', 'Group'))
    expect(found.controlDeadRoom.join('\n')).toMatch(
      /"Group findings" uses \d+ % of its 300px \(\d+px empty\)/
    )
  })

  test('is quiet for a select sized to "Group by: Severity"', async ({ page }) => {
    const found = await at(page, 1440, groupTrigger('width:auto', 'Group by: Severity'))
    expect(found.controlDeadRoom).toEqual([])
  })

  test('counts the width a ToolbarSlot holds for the widest value as content', async ({ page }) => {
    const slot = `<span data-slot="toolbar-slot" style="display:inline-grid;grid-template-columns:minmax(0,1fr)">
        <span aria-hidden="true" style="grid-area:1/1;visibility:hidden">Group by: Component</span>
        <span style="grid-area:1/1;width:0;min-width:100%">Group by</span></span>`
    const found = await at(page, 1440, groupTrigger('width:auto', slot))
    expect(found.controlDeadRoom).toEqual([])
  })

  test('measures at the default desktop size only', async ({ page }) => {
    const found = await at(page, 1024, groupTrigger('width:300px', 'Group'))
    expect(found.controlDeadRoom).toEqual([])
  })

  test('leaves out a short text button and an icon square', async ({ page }) => {
    const found = await at(
      page,
      1440,
      `<main style="width:900px"><div style="display:flex;gap:8px">
        <button data-slot="button" style="height:32px;padding:0 12px;display:inline-flex;align-items:center;gap:8px">${chevron}<span>Add</span></button>
        <button data-slot="button" aria-label="Refresh" style="height:32px;width:32px;padding:0">${chevron}</button>
      </div></main>`
    )
    expect(found.controlDeadRoom).toEqual([])
  })

  test('counts a decorative key cap as content (the triage buttons)', async ({ page }) => {
    const found = await at(
      page,
      1440,
      `<main style="width:900px"><div style="display:flex;gap:8px">
        <button data-slot="button" style="height:36px;padding:0 16px;display:inline-flex;align-items:center;gap:8px">${chevron}<span>Exit</span><kbd aria-hidden="true" style="border:1px solid #999;padding:0 4px;font-size:12px">Esc</kbd></button>
        <button data-slot="button" style="height:36px;padding:0 16px;display:inline-flex;align-items:center;gap:8px">${chevron}<span>Triage</span><kbd aria-hidden="true" data-text="t" class="cap" style="border:1px solid #999;padding:0 4px;font-size:12px"></kbd></button>
      </div><style>.cap::before{content:attr(data-text)}</style></main>`
    )
    expect(found.controlDeadRoom).toEqual([])
  })

  test('leaves out a labelled form field and a control that fills its column', async ({ page }) => {
    const found = await at(
      page,
      1440,
      `<main style="width:900px">
        <div style="display:flex;gap:8px;align-items:center">
          <label for="sev">Severity</label>
          <button id="sev" data-slot="select-trigger" role="combobox" style="width:240px;height:32px;display:flex;justify-content:space-between;padding:0 12px"><span>Low</span>${chevron}</button>
        </div>
        <div style="width:400px"><button data-slot="button" style="width:100%;height:36px">Sign in</button></div>
        <div style="display:grid;grid-template-columns:200px 200px;gap:8px">
          <button data-slot="button" style="height:36px">Domain</button>
          <button data-slot="button" style="height:36px">Address</button>
        </div>
        <div style="display:flex;width:600px"><button data-slot="button" style="flex:1;height:36px">Continue</button></div>
      </main>`
    )
    expect(found.controlDeadRoom).toEqual([])
  })

  test('flags a menu much wider than its widest item, not one sized by it', async ({ page }) => {
    const menu = (width: string) =>
      `<button aria-controls="m1" aria-label="Group findings" style="width:120px;height:32px">Group by</button>
       <div id="m1" data-slot="select-content" role="listbox" style="position:absolute;top:40px;left:0;width:${width};border:1px solid #ccc">
         <div style="padding:4px">
           <div role="option" style="display:flex;gap:8px;padding:6px 32px 6px 8px"><span>No grouping</span></div>
           <div role="option" style="display:flex;gap:8px;padding:6px 32px 6px 8px"><span>CVE</span></div>
         </div>
       </div>`
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.setContent(doc(menu('300px')))
    expect((await findMenuDeadRoom(page)).join('\n')).toMatch(
      /menu of "Group findings" 30\dpx for a \d+px widest item/
    )
    await page.setContent(doc(menu('max-content')))
    expect(await findMenuDeadRoom(page)).toEqual([])
  })

  test('is quiet for a menu whose hint lines wrap at its width', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.setContent(
      doc(`<button aria-controls="m3" style="width:40px;height:32px">...</button>
       <div id="m3" data-slot="dropdown-menu-content" role="menu" style="position:absolute;top:40px;left:0;width:360px;padding:4px;border:1px solid #ccc">
         <div role="menuitem" style="display:flex;flex-direction:column;align-items:flex-start;padding:6px 8px">
           <span>Ours</span><span style="font-size:12px">${'It belongs to your organization and stays in the inventory. '.repeat(3)}</span>
         </div>
       </div>`)
    )
    expect(await findMenuDeadRoom(page)).toEqual([])
  })

  test('is quiet for a menu whose explanation paragraph wraps at its width', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.setContent(
      doc(`<button aria-controls="m4" style="width:140px;height:32px">Decide monitoring</button>
       <div id="m4" data-slot="dropdown-menu-content" role="menu" style="position:absolute;top:40px;left:0;width:360px;padding:4px;border:1px solid #ccc">
         <p style="font-size:12px;margin:0;padding:6px 8px">${'Discovered names waiting for a decision. '.repeat(4)}</p>
         <div role="menuitemradio" style="display:flex;gap:8px;padding:6px 8px 6px 32px"><span>Decide monitoring</span><span>200</span></div>
         <div role="menuitem" style="display:flex;padding:6px 8px"><span>All reasons</span></div>
       </div>`)
    )
    expect(await findMenuDeadRoom(page)).toEqual([])
  })

  test('judges a list as wide as its trigger by the trigger', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.setContent(
      doc(`<button aria-controls="m2" style="width:400px;height:32px">Low</button>
       <div id="m2" data-slot="select-content" role="listbox" style="position:absolute;top:40px;left:0;width:400px">
         <div role="option" style="padding:6px 32px 6px 8px">Low</div>
         <div role="option" style="padding:6px 32px 6px 8px">High</div>
       </div>`)
    )
    expect(await findMenuDeadRoom(page)).toEqual([])
  })
})

test.describe('layout matrix detector: page dead room', { tag: ['@shell'] }, () => {
  const page2 = (inner: string) =>
    `<main><div data-slot="page-stack" style="width:1400px">
      <div data-slot="page-header"><h1>Assets</h1></div>
      ${inner}
    </div></main>`
  const cards = (maxWidth: string) =>
    `<div><div style="max-width:${maxWidth};display:flex;flex-direction:column;gap:8px">
      ${'<div style="border:1px solid #ccc;height:64px">No owner 1,401</div>'.repeat(4)}
    </div></div>`

  test('flags content capped in one corner of a wide page', async ({ page }) => {
    await page.setViewportSize({ width: 1600, height: 900 })
    await page.setContent(doc(page2(cards('840px'))))
    const found = await findMatrixBreaks(page)
    expect(found.pageDeadRoom.join('\n')).toMatch(/content ends at 60% of the page/)
  })

  test('is quiet when the content uses the width, below 1440 px, or for an empty state', async ({
    page,
  }) => {
    await page.setViewportSize({ width: 1600, height: 900 })
    await page.setContent(
      doc(
        page2(
          `<div style="display:grid;grid-template-columns:360px 1fr;gap:24px">${cards('360px')}<table style="width:100%;border:1px solid #ccc"><tr><td>row</td></tr></table></div>`
        )
      )
    )
    expect((await findMatrixBreaks(page)).pageDeadRoom).toEqual([])
    await page.setViewportSize({ width: 1280, height: 900 })
    await page.setContent(doc(page2(cards('840px'))))
    expect((await findMatrixBreaks(page)).pageDeadRoom).toEqual([])
    await page.setViewportSize({ width: 1600, height: 900 })
    await page.setContent(
      doc(
        page2(
          `<div data-slot="empty-state" style="max-width:400px;height:240px;border:1px dashed #ccc">Nothing yet</div>`
        )
      )
    )
    expect((await findMatrixBreaks(page)).pageDeadRoom).toEqual([])
  })
})

/**
 * Page widths (owner report 2026-12-19, Settings > Scan approval at 1920 px):
 * a declared narrow page is not dead room; a framed block capped short of its
 * column (edgeDisagree) and a shell notice wider than the page's column
 * (noticeOffColumn) are.
 */
test.describe('layout matrix detector: page widths', { tag: ['@shell'] }, () => {
  const formPage = (attrs: string, inner: string, notice = '') =>
    `<main style="padding:0 24px"><div data-slot="page-stack" ${attrs} style="max-width:1024px;margin:0 auto">
      <div data-slot="page-header"><h1>Scan approval</h1></div>
      <div data-slot="settings-column">${inner}</div>
    </div>${notice}</main>`
  const section = (style = '') =>
    `<section style="border-top:1px solid #ccc;height:240px;${style}">Mode</section>`

  test('a form page is measured like any page: capped content is dead room', async ({ page }) => {
    await page.setViewportSize({ width: 1920, height: 1080 })
    await page.setContent(
      doc(
        `<main><div data-slot="page-stack" style="width:1800px"><div data-slot="page-header"><h1>Scan approval</h1></div><div style="max-width:1024px">${section()}</div></div></main>`
      )
    )
    expect((await findMatrixBreaks(page)).pageDeadRoom.join('\n')).toMatch(/content ends at/)
  })

  test('flags a framed block that ends short of its column', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.setContent(
      doc(
        formPage(
          'data-page-width="form"',
          section() +
            `<div role="status" style="border:1px solid #c90;max-width:600px;height:40px">Notice</div>`
        )
      )
    )
    expect((await findMatrixBreaks(page)).edgeDisagree.join('\n')).toMatch(
      /"div "Notice"" ends 422 px before its column \(602 of 1024 px\)/
    )
  })

  test('is quiet for blocks that run to the column end and for short text', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.setContent(
      doc(
        formPage(
          'data-page-width="form"',
          section() +
            `<p style="max-width:640px">A hint that wraps at the reading measure.</p>` +
            `<div role="status" style="border:1px solid #c90;height:40px">Notice</div>`
        )
      )
    )
    expect((await findMatrixBreaks(page)).edgeDisagree).toEqual([])
  })

  test('flags a shell notice wider than the page column, and not one aligned with it', async ({
    page,
  }) => {
    await page.setViewportSize({ width: 1920, height: 1080 })
    const notice = (frame: string) =>
      `<div data-slot="shell-notice" style="padding:0 24px"><div data-slot="page-notice-frame" style="${frame}"><div role="alert" style="border:1px solid #c90;height:36px">Vulnerability data has not been loaded yet.</div></div></div>`
    await page.setContent(doc(formPage('data-page-width="form"', section(), notice(''))))
    expect((await findMatrixBreaks(page)).noticeOffColumn.join('\n')).toMatch(
      /notice "Vulnerability data has not bee" spans 48\.\.1872 px, the page 448\.\.1472 px/
    )
    await page.setContent(
      doc(formPage('data-page-width="form"', section(), notice('max-width:1024px;margin:0 auto')))
    )
    expect((await findMatrixBreaks(page)).noticeOffColumn).toEqual([])
  })
})

/**
 * One page frame (owner report 2026-12-20, Settings > Integrations at 1920 px):
 * Notification channels ran 280..1873 px, Event forwarding sat centred at
 * 394..1738 px. Every page's stack and header take the shell's frame.
 */
test.describe('layout matrix detector: page frame', { tag: ['@shell'] }, () => {
  const shell = (stackStyle: string, inner = '') =>
    `<main id="content" style="width:1600px;overflow:auto"><div style="padding:0 24px">
      <div data-slot="page-stack" style="${stackStyle}">
        <div data-slot="page-header"><h1>Event forwarding</h1></div>
        ${inner || '<table style="width:100%;border:1px solid #ccc"><tr><td>row</td></tr></table>'}
      </div></div></main>`

  test('flags a stack capped and centred off the frame', async ({ page }) => {
    await page.setViewportSize({ width: 1920, height: 1080 })
    await page.setContent(doc(shell('max-width:1344px;margin:0 auto')))
    const found = await findMatrixBreaks(page)
    expect(found.frameEdges.join('\n')).toMatch(
      /^page spans \d+\.\.\d+ px, the page frame \d+\.\.\d+ px/m
    )
  })

  test('is quiet for a stack on the frame, and below 1440 px', async ({ page }) => {
    await page.setViewportSize({ width: 1920, height: 1080 })
    await page.setContent(doc(shell('')))
    expect((await findMatrixBreaks(page)).frameEdges).toEqual([])
    await page.setViewportSize({ width: 1280, height: 900 })
    await page.setContent(doc(shell('max-width:900px;margin:0 auto')))
    expect((await findMatrixBreaks(page)).frameEdges).toEqual([])
  })

  test('flags a page with no stack', async ({ page }) => {
    await page.setViewportSize({ width: 1920, height: 1080 })
    await page.setContent(
      doc(`<main id="content"><div style="max-width:800px"><h1>Own frame</h1></div></main>`)
    )
    expect((await findMatrixBreaks(page)).frameEdges).toEqual([
      'no page stack: the page draws a frame of its own',
    ])
  })

  test('measures the panel under a tab strip, not the strip', async ({ page }) => {
    await page.setViewportSize({ width: 1920, height: 1080 })
    await page.setContent(
      doc(
        shell(
          '',
          `<div data-slot="tabs"><div role="tablist" style="border-bottom:1px solid #ccc"><button role="tab">A</button></div>
           <div role="tabpanel"><div style="max-width:700px;border:1px solid #ccc;height:300px">Paths</div></div></div>`
        )
      )
    )
    expect((await findMatrixBreaks(page)).pageDeadRoom.join('\n')).toMatch(/content ends at/)
  })

  test('is quiet for a filter row over an empty state', async ({ page }) => {
    await page.setViewportSize({ width: 1920, height: 1080 })
    await page.setContent(
      doc(
        shell(
          '',
          `<div style="display:flex;gap:8px"><button style="border:1px solid #ccc">All severities</button></div>
           <div><div data-slot="empty-state" style="height:240px;text-align:center">No notifications yet</div></div>`
        )
      )
    )
    expect((await findMatrixBreaks(page)).pageDeadRoom).toEqual([])
  })

  test('flags a fixed-size diagram in a wide card and a narrow table', async ({ page }) => {
    await page.setViewportSize({ width: 1920, height: 1080 })
    await page.setContent(
      doc(
        shell(
          '',
          `<div style="border:1px solid #ccc;padding:16px"><svg width="480" height="300"></svg></div>
           <div><table style="width:600px;border:1px solid #ccc"><tr><td>row</td></tr></table></div>`
        )
      )
    )
    const found = await findMatrixBreaks(page)
    expect(found.narrowCanvas.join('\n')).toMatch(/^svg 480 px in a \d+ px card/)
    expect(found.narrowTable.join('\n')).toMatch(/^table 600 px in a \d+ px frame/)
  })
})
