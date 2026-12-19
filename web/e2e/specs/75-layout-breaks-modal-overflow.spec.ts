import { test, expect, type Page } from '@playwright/test'
import { findBreaks } from '../helpers/text-breaks'

/**
 * Owner report 2026-12-19 (production, "Connect Tenable.sc", desktop): the
 * two-option choice "Where the connector runs" drew "A connector of your own
 * (a sensor you run)" over "This platform (no connector to install)", and the
 * dialog body scrolled sideways. The shared ChoiceGroup's segments are
 * buttons in a grid of equal columns with a one-line label; a page-wide text
 * rule gave them auto side margins, which take a grid item's stretch away, so
 * the first segment shrank to its label, grew past its column and covered
 * the second, and the second ran past the group and widened the body. Its own
 * overflow clip cut nothing, so neither "text cut" nor "text over text" fired,
 * and the matrix never opened the dialog (only a page's first header button).
 * These checks run on that markup: the old segments are flagged (controls
 * overlapping, the body scrolling sideways), the fixed ones (each segment
 * fills its column, a label that does not fit stacks the group) are not, and
 * a code block that scrolls on its own does not count.
 */

const LONG = [
  'A connector of your own (a sensor you run)',
  'This platform (no connector to install)',
]

/** The ChoiceGroup markup in a dialog body of 510 px (the `md` dialog at 1440), plain CSS. */
function dialog(segment: string, track: string, extra = '') {
  const items = LONG.map(
    (l, i) =>
      `<button role="radio" aria-checked="${i === 0}" style="min-width:0;height:26px;padding:0 12px;border:0;font:500 13px sans-serif;${segment}">${l}</button>`
  ).join('')
  return `<!doctype html><html><body style="margin:0;font:14px sans-serif">
  <div role="dialog" style="position:fixed;top:40px;left:465px;width:510px;max-height:600px;display:flex;flex-direction:column;overflow:hidden;border:1px solid #ccc">
    <h2 style="margin:16px 24px">Connect</h2>
    <div data-slot="dialog-body" style="min-height:0;flex:1;overflow-y:auto;padding:8px 24px">
      <div style="min-width:0">
        <div role="radiogroup" aria-label="Where the connector runs" style="display:grid;gap:2px;min-width:0;padding:2px;border:1px solid #ccc;${track}">${items}</div>
      </div>
      ${extra}
    </div>
  </div></body></html>`
}

const ROW = 'grid-auto-columns:minmax(0,1fr);grid-auto-flow:column'
const ONE_LINE = 'white-space:nowrap;overflow:hidden;text-overflow:ellipsis'
/** What the page-wide centred-text rule gave a muted, centred segment. */
const AUTO_MARGINS = 'margin-inline:auto'
/**
 * The labels' one-line width as measured in the app (about 270 px in Inter),
 * fixed so the case does not hang on the fonts of the machine that runs it.
 */
const LABEL_WIDTH = 'min-width:270px'

async function breaks(p: Page, html: string) {
  await p.setViewportSize({ width: 1440, height: 900 })
  await p.setContent(html)
  return findBreaks(p, { scope: '[role=dialog]' })
}

test.describe('layout-break detector: a choice and a dialog body', { tag: ['@shell'] }, () => {
  test('flags the old segments: one over the other, and the body scrolling sideways', async ({
    page,
  }) => {
    const found = await breaks(page, dialog(`${ONE_LINE};${AUTO_MARGINS};${LABEL_WIDTH}`, ROW))
    expect(found.overlaps.join('\n')).toMatch(
      /control "A connector of your own.*" over control "This platform/
    )
    expect(found.clipped.join('\n')).toMatch(/dialog-body scrolls sideways by \d+px/)
  })

  test('is quiet for segments that fill their column and labels that fit', async ({ page }) => {
    const short = dialog(`${ONE_LINE};width:100%`, ROW).replace(LONG[0], 'My own connector')
    const found = await breaks(page, short.replace(LONG[1], 'This platform'))
    expect(found.overlaps).toEqual([])
    expect(found.clipped).toEqual([])
  })

  test('is quiet for a group stacked because a label does not fit its column', async ({ page }) => {
    const found = await breaks(page, dialog('width:100%;min-height:36px;height:auto', ''))
    expect(found.overlaps).toEqual([])
    expect(found.clipped).toEqual([])
  })

  test('is quiet for a code block that scrolls on its own inside the body', async ({ page }) => {
    const pre = `<pre style="overflow-x:auto;background:#eee;padding:8px;font:12px monospace">docker run -d --name connector-tenable --restart unless-stopped --read-only --cap-drop ALL --security-opt no-new-privileges:true</pre>`
    const found = await breaks(
      page,
      dialog(`${ONE_LINE};width:100%`, ROW, pre)
        .replace(LONG[0], 'My own connector')
        .replace(LONG[1], 'This platform')
    )
    expect(found.clipped).toEqual([])
  })

  test('flags a dialog body widened by a row that does not shrink', async ({ page }) => {
    const wide = `<div style="display:flex;gap:8px"><span style="white-space:nowrap">${'Tenable.sc address and port '.repeat(3)}</span></div>`
    const found = await breaks(
      page,
      dialog(`${ONE_LINE};width:100%`, ROW, wide)
        .replace(LONG[0], 'My own connector')
        .replace(LONG[1], 'This platform')
    )
    expect(found.clipped.join('\n')).toMatch(/dialog-body scrolls sideways/)
  })

  test('flags a label that runs out of its own button', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.setContent(
      `<!doctype html><html><body><main style="width:600px;font:14px sans-serif"><div style="display:flex;gap:40px">
        <button style="width:80px;white-space:nowrap;overflow:visible">Fetch from the provider</button>
        <span>next</span></div></main></body></html>`
    )
    const found = await findBreaks(page)
    expect(found.overlaps.join('\n')).toMatch(/label runs out of its control by \d+px: "Fetch from/)
  })

  test('is quiet for two buttons that only touch', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.setContent(
      `<!doctype html><html><body><main style="width:600px;font:14px sans-serif"><div style="display:flex">
        <button style="width:120px;height:32px">Filters</button>
        <button style="width:120px;height:32px;margin-left:-1px">Search</button></div></main></body></html>`
    )
    expect((await findBreaks(page)).overlaps).toEqual([])
  })

  test('is quiet for two undrawn hit areas that overlap (a touch target under its neighbour)', async ({
    page,
  }) => {
    await page.setViewportSize({ width: 360, height: 800 })
    await page.setContent(
      `<!doctype html><html><body><main style="width:340px;font:14px sans-serif"><div style="display:flex;align-items:center">
        <button style="background:none;border:0;padding:0 20px 0 8px">Score 65 of 100</button>
        <button aria-label="Actions" style="background:none;border:0;width:44px;height:44px;margin-left:-12px">...</button>
      </div></main></body></html>`
    )
    expect((await findBreaks(page)).overlaps).toEqual([])
  })
})
