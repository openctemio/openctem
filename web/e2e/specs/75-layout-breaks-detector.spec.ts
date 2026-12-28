import { test, expect } from '@playwright/test'
import { englishOnlyStrings, findBreaks } from '../helpers/text-breaks'
import { probeRowMix } from '../helpers/page-anatomy'
import { settle } from '../helpers/layout-breaks'

/**
 * The layout-break detector (helpers/text-breaks.ts) must catch a labelled
 * button or link that a frame cuts: "Manage" shown as "Mana" at the right edge
 * of a table whose last column was 48 px wide (owner report 2026-11-20). It
 * also must stay quiet for a label that fits and a label that ends in an
 * ellipsis by design.
 *
 * A scroller is no excuse (owner report 2026-11-20, /assets Activity at
 * 390 px: the period token "Last 7 d..." faded at the strip's edge and the
 * tokens after it out of view read as hidden buttons): a control cut by a
 * scroller's edge as the page opens is flagged, and a one-line strip that
 * scrolls sideways may hide no control. A wide table may keep whole columns
 * past its edge (a table is read by scrolling), and a phone title row may not
 * hold one icon control alone at its end.
 */

const page = (frame: string, cell: string) => `<!doctype html><html><body>
<main style="width:600px;padding:8px;font:14px sans-serif">
  <div style="${frame}">
    <table style="width:100%;table-layout:fixed;border-collapse:collapse"><tbody><tr>
      <td style="width:520px">GitHub example-org</td>
      <td style="${cell}">${'<a href="/x" style="white-space:nowrap;display:inline-flex">Manage</a>'}</td>
    </tr></tbody></table>
  </div>
</main></body></html>`

const CLIP = 'overflow-x:clip;width:600px'

test.describe('layout-break detector: controls cut by their frame', { tag: ['@shell'] }, () => {
  test('flags a labelled link cut at the table frame edge', async ({ page: p }) => {
    await p.setContent(page(CLIP, 'width:30px;overflow:hidden'))
    const found = await findBreaks(p)
    expect(found.clipped.join('\n')).toMatch(/control cut by its frame.*Manage/)
  })

  test('flags a labelled link pushed past a clipping table frame', async ({ page: p }) => {
    await p.setContent(page(CLIP, 'width:48px;padding-left:40px'))
    const found = await findBreaks(p)
    expect(found.clipped.join('\n')).toMatch(/control cut by its frame.*Manage/)
  })

  test('is quiet when the label fits', async ({ page: p }) => {
    await p.setContent(page(CLIP, 'width:80px'))
    expect((await findBreaks(p)).clipped).toEqual([])
  })

  test("flags a control cut by a scroller's edge", async ({ page: p }) => {
    await p.setContent(page('overflow-x:auto;width:540px', 'width:80px'))
    expect((await findBreaks(p)).clipped.join('\n')).toMatch(/cut by a scroller's edge.*Manage/)
  })

  test("is quiet for a table column wholly past a scroller's edge", async ({ page: p }) => {
    await p.setContent(page('overflow-x:auto;width:500px', 'width:80px;padding-left:40px'))
    expect((await findBreaks(p)).clipped).toEqual([])
  })
})

const strip = (n: number) => `<!doctype html><html><body>
<main style="width:390px;font:14px sans-serif">
  <div style="display:flex;gap:8px;overflow-x:auto;width:300px;height:36px">
    ${Array.from({ length: n }, (_, i) => `<button style="flex:none;width:120px">Token ${i}</button>`).join('')}
  </div>
</main></body></html>`

test.describe('layout-break detector: sideways strips', { tag: ['@shell'] }, () => {
  test('flags a strip that cuts one token and hides the next', async ({ page: p }) => {
    await p.setContent(strip(4))
    const found = (await findBreaks(p)).clipped.join('\n')
    expect(found).toMatch(/control cut at the edge of a sideways strip: "Token 2"/)
    expect(found).toMatch(/control hidden in a sideways strip: "Token 3"/)
  })

  test('is quiet for a strip whose tokens all fit', async ({ page: p }) => {
    await p.setContent(strip(2))
    expect((await findBreaks(p)).clipped).toEqual([])
  })
})

test.describe('layout-break detector: phone title row', { tag: ['@phone', '@shell'] }, () => {
  const row = (end: string) => `<!doctype html><html><body><main style="width:358px">
  <div data-slot="list-title-row" style="display:flex;justify-content:space-between;width:358px">
    <h2 style="margin:0">Appeared 126</h2>${end}
  </div></main></body></html>`

  test('flags one icon control alone at its end', async ({ page: p }) => {
    await p.setViewportSize({ width: 390, height: 844 })
    await p.setContent(row('<button aria-label="Refresh" style="width:36px;height:36px"></button>'))
    expect((await findBreaks(p)).lopsided.join('\n')).toMatch(/one icon control alone: "Refresh"/)
  })

  test('flags a "..." menu alone at its end (no exemption)', async ({ page: p }) => {
    await p.setViewportSize({ width: 390, height: 844 })
    await p.setContent(
      row(
        '<button aria-label="More actions" aria-haspopup="menu" style="width:36px;height:36px"></button>'
      )
    )
    expect((await findBreaks(p)).lopsided.join('\n')).toMatch(
      /one icon control alone: "More actions"/
    )
  })

  test('looks at the end of a lead row, not at the info button beside its name', async ({
    page: p,
  }) => {
    const lead = (end: string) => `<!doctype html><html><body><main style="width:358px">
  <div data-slot="page-lead" style="display:flex;justify-content:space-between;width:358px">
    <div data-slot="page-lead-start" style="display:flex"><h2 style="margin:0">Overview</h2>
      <button aria-label="About this page" style="width:36px;height:36px"></button></div>
    ${end}</div></main></body></html>`
    await p.setViewportSize({ width: 390, height: 844 })
    await p.setContent(lead(''))
    expect((await findBreaks(p)).lopsided).toEqual([])
    await p.setContent(
      lead(
        '<div data-slot="page-lead-end"><button aria-label="Refresh" style="width:36px;height:36px"></button></div>'
      )
    )
    expect((await findBreaks(p)).lopsided.join('\n')).toMatch(/one icon control alone: "Refresh"/)
  })

  test('is quiet for a labelled main action', async ({ page: p }) => {
    await p.setViewportSize({ width: 390, height: 844 })
    await p.setContent(row('<button style="height:36px">Add asset</button>'))
    expect((await findBreaks(p)).lopsided).toEqual([])
  })
})

// A Vietnamese page that publishes a document in English (the legal pages:
// the text is the administrator's, in the language it is published in). The
// document is marked lang="en"; our chrome around it must still be translated.
test.describe('layout-break detector: untranslated text', { tag: ['@shell'] }, () => {
  const en = () => englishOnlyStrings()[0]
  const viPage = (body: string) =>
    `<!doctype html><html lang="vi"><body><main style="width:600px;font:14px sans-serif">${body}</main></body></html>`

  test('flags an English catalog string on a vi page', async ({ page: p }) => {
    await p.setContent(viPage(`<p>${en()}</p>`))
    expect((await findBreaks(p, { vi: true })).untranslated).toContain(en())
  })

  test('is quiet for English text marked lang="en" on a vi page', async ({ page: p }) => {
    await p.setContent(
      viPage(
        `<article lang="en"><section><p>${en()}</p><p title="${en()}">Terms</p></section></article>`
      )
    )
    expect((await findBreaks(p, { vi: true })).untranslated).toEqual([])
  })

  test('flags the chrome around an English document', async ({ page: p }) => {
    await p.setContent(
      viPage(`<nav><a href="/x">${en()}</a></nav><article lang="en-GB"><p>Text</p></article>`)
    )
    expect((await findBreaks(p, { vi: true })).untranslated).toContain(en())
  })
})

// /scans/workflows/[id]: the React Flow canvas draws its nodes at the zoom a
// person picks; a node cut by the pane or of another height than its
// neighbour is not page layout.
test.describe('layout-break detector: zoomable canvas', { tag: ['@shell'] }, () => {
  const canvas = (cls: string, left = 200) => `<!doctype html><html><body>
  <main style="width:600px;font:14px sans-serif">
    <div class="${cls}" style="width:300px;height:200px;overflow:hidden;position:relative">
      <div style="position:absolute;left:${left}px;top:20px;display:flex;align-items:center;gap:8px">
        <button style="height:24px;white-space:nowrap">Port scan</button>
        <button style="height:40px;white-space:nowrap">Subdomain discovery</button>
      </div>
    </div>
  </main></body></html>`

  test('flags a cut node and mixed heights outside a canvas', async ({ page: p }) => {
    await p.setContent(canvas('pane'))
    expect((await findBreaks(p)).clipped.join('\n')).toMatch(/Subdomain discovery/)
    await p.setContent(canvas('pane', 8))
    expect((await findBreaks(p)).mixedRows.join('\n')).toMatch(/Port scan/)
  })

  test('is quiet for the nodes of a React Flow canvas', async ({ page: p }) => {
    await p.setContent(canvas('react-flow'))
    expect((await findBreaks(p)).clipped).toEqual([])
    await p.setContent(canvas('react-flow', 8))
    expect((await findBreaks(p)).mixedRows).toEqual([])
  })
})

// A link-styled button (the kit Button's `link` variant: an inline text
// trigger such as "Show all") is text, not a control: mixedRows and
// probeRowMix (helpers/page-anatomy.ts) both leave it out, so the two
// detectors agree on one row.
test.describe('layout-break detector: a link-styled button is text', { tag: ['@shell'] }, () => {
  const row = (
    variant: string
  ) => `<!doctype html><html><body style="margin:0;font:14px sans-serif">
  <main style="width:900px;padding:8px">
    <div data-slot="list-toolbar" style="display:flex;align-items:center;gap:8px">
      <button data-slot="button" data-variant="outline" style="height:32px">Export</button>
      <button data-slot="button" data-variant="${variant}" style="height:20px;padding:0;border:0;background:none">Show all</button>
    </div>
  </main></body></html>`

  test('flags a control of another height in both detectors', async ({ page: p }) => {
    await p.setContent(row('outline'))
    expect((await findBreaks(p)).mixedRows.join('\n')).toMatch(/Show all 20/)
    expect((await probeRowMix(p)).length).toBe(1)
  })

  test('is quiet in both detectors for a link-styled button', async ({ page: p }) => {
    await p.setContent(row('link'))
    expect((await findBreaks(p)).mixedRows).toEqual([])
    expect(await probeRowMix(p)).toEqual([])
  })
})

/**
 * The walk measures finished pages only. On a busy machine the network is
 * quiet before the app has started: main is drawn, without a placeholder; then
 * come the loading rows, then the rows, and last the columns that fit.
 */
test.describe('layout walk: waits for the finished page', { tag: ['@shell'] }, () => {
  const steps = (rows: string) => `<!doctype html><html><body>
<main style="width:600px;padding:8px"><h1>Tasks</h1><div id="list"></div></main>
<script>
  const list = document.getElementById('list')
  const table = (head, body) => '<table><thead><tr>' + head + '</tr></thead><tbody>' + body + '</tbody></table>'
  setTimeout(() => { list.innerHTML = table('<th>Task</th><th>Due</th>', '<tr><td data-slot="skeleton">-</td></tr>') }, 700)
  ${rows}
</script></body></html>`

  test('measures after the loading rows and after the last change', async ({ page: p }) => {
    await p.setContent(
      steps(`
  setTimeout(() => { list.innerHTML = table('<th>Task</th><th>Due</th>', '<tr><td>Rotate keys</td></tr>') }, 2500)
  setTimeout(() => { list.innerHTML = table('<th>Task</th>', '<tr><td>Rotate keys</td></tr>') }, 2800)`)
    )
    await settle(p)
    await expect(p.locator('[data-slot="skeleton"]')).toHaveCount(0, { timeout: 1 })
    expect(await p.locator('th').allTextContents()).toEqual(['Task'])
  })

  test('does not wait for a section that loads when it is scrolled to', async ({ page: p }) => {
    await p.setContent(
      '<main><h1>Settings</h1><div style="height:3000px"></div><div data-slot="skeleton">-</div></main>'
    )
    await settle(p, 12_000)
  })

  test('fails on a page that never finishes', async ({ page: p }) => {
    await p.setContent(steps(''))
    await expect(settle(p, 3_000)).rejects.toThrow(/still loading after 3 s.*skeleton/)
  })
})
