import { test, expect, type Page } from '@playwright/test'
import { layoutIssues, type LayoutIssue } from '../design/layout-checks'

/**
 * The clipped and overlap checks of design/layout-checks.ts read boxes as they
 * are drawn. The UI review of 2026-12-07 found about 270 false overlaps in the
 * console and about 3,000 rejected hits in the tenant app, from four shapes:
 *
 *   - the page behind an open dialog, sheet or menu (marked
 *     `data-aria-hidden="true"` by the layer) compared with the layer;
 *   - sidebar items scrolled past the end of the sidebar's scroll area,
 *     compared with the footer below it, and sheet text below the fold of the
 *     sheet's scrolling body, called cut by the sheet;
 *   - the skip link, a fixed element parked above the screen, called cut by
 *     the shell's clipping wrapper;
 *   - an icon button whose only text is its screen-reader label, called a
 *     label that spills out of the control.
 *
 * Each fixture holds the false shape and a real defect of the same kind in the
 * same structure: the false shape is quiet, the real defect is still reported.
 */

const CSS = `
  body { margin: 0; font: 14px/20px sans-serif }
  .sr-only { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden;
    clip-path: inset(50%); white-space: nowrap; border-width: 0 }
  a, button { display: block }
  .touch { position: relative }
  .touch::before { content: ''; position: absolute; top: 0; bottom: 0; left: -4px; right: -4px }
`

async function issues(page: Page, body: string): Promise<LayoutIssue[]> {
  await page.setViewportSize({ width: 800, height: 600 })
  await page.setContent(
    `<!doctype html><html><head><style>${CSS}</style></head><body>${body}</body></html>`
  )
  return page.evaluate(layoutIssues)
}

const details = (found: LayoutIssue[], kind: LayoutIssue['kind']) =>
  found
    .filter((i) => i.kind === kind)
    .map((i) => i.detail)
    .join('\n')

// A sidebar: a scroll area of 10 items (400 px) in 200 px, a footer below it.
const sidebar = (extraInScroller = '', footerStyle = '') => `
  <aside style="position:fixed;left:0;top:0;width:200px;height:260px;display:flex;flex-direction:column">
    <div data-slot="sidebar-content" style="height:200px;overflow:auto;position:relative">
      ${Array.from({ length: 10 }, (_, i) => `<a href="/p${i}" style="height:40px">Item ${i}</a>`).join('')}
      ${extraInScroller}
    </div>
    <div data-slot="sidebar-footer" style="height:60px;${footerStyle}">
      <button style="width:200px;height:40px">Help</button>
    </div>
  </aside>`

test.describe('layout checks: overlap reads boxes as drawn', { tag: ['@shell'] }, () => {
  test('a sidebar item scrolled under the footer is no overlap', async ({ page }) => {
    expect(details(await issues(page, sidebar()), 'overlap')).toBe('')
  })

  test('two controls drawn over each other in one scroller are still reported', async ({
    page,
  }) => {
    const found = await issues(
      page,
      sidebar(
        '<button style="position:absolute;left:10px;top:50px;width:120px;height:30px">Pinned</button>'
      )
    )
    expect(details(found, 'overlap')).toMatch(/Item 1.*overlaps.*Pinned|Pinned.*overlaps.*Item 1/)
  })

  test('a footer pulled over the visible part of the scroll area is still reported', async ({
    page,
  }) => {
    const found = await issues(page, sidebar('', 'margin-top:-60px'))
    expect(details(found, 'overlap')).toMatch(/Item [34].*overlaps.*Help/)
    // The items scrolled out of view below the footer stay quiet.
    expect(details(found, 'overlap')).not.toMatch(/Item [5-9]/)
  })

  const modal = (dialog: string) => `
    <div data-aria-hidden="true" aria-hidden="true">
      <a href="/behind" style="position:absolute;left:300px;top:100px;width:200px;height:30px">Behind the scrim</a>
    </div>
    <div role="dialog" aria-modal="true" style="position:fixed;left:280px;top:80px;width:300px;height:200px">
      ${dialog}
    </div>`

  test('the page behind an open modal layer is not compared with the layer', async ({ page }) => {
    const found = await issues(
      page,
      modal(
        '<button style="position:absolute;left:20px;top:20px;width:200px;height:30px">Close</button>'
      )
    )
    expect(found).toEqual([])
  })

  test('two controls overlapping inside the open layer are still reported', async ({ page }) => {
    const found = await issues(
      page,
      modal(`<button style="position:absolute;left:20px;top:20px;width:200px;height:30px">Close</button>
             <button style="position:absolute;left:60px;top:30px;width:200px;height:30px">Save</button>`)
    )
    expect(details(found, 'overlap')).toMatch(/Close.*overlaps.*Save/)
    expect(details(found, 'overlap')).not.toMatch(/Behind/)
  })

  test('a collapsed inert group is not compared with the next group', async ({ page }) => {
    const found = await issues(
      page,
      `<div inert style="height:0;overflow:hidden"><a href="/hidden" style="height:40px">Hidden item</a></div>
       <a href="/next" style="height:40px">Next group</a>`
    )
    expect(found).toEqual([])
  })
})

test.describe('layout checks: clipped reads boxes as drawn', { tag: ['@shell'] }, () => {
  const shell = (inside: string) => `
    <div data-slot="sidebar-wrapper" style="height:600px;overflow:clip">
      <a href="#content" style="position:fixed;left:180px;top:0;transform:translateY(-208px);padding:8px 16px;white-space:nowrap">Skip to main content</a>
      ${inside}
    </div>`

  test('the skip link parked above the screen is not cut by the shell', async ({ page }) => {
    expect(details(await issues(page, shell('')), 'clipped')).toBe('')
  })

  test('text pushed past the shell edge is still reported', async ({ page }) => {
    const found = await issues(
      page,
      shell('<p style="margin:0;padding-top:620px;white-space:nowrap">Pushed below the shell</p>')
    )
    expect(details(found, 'clipped')).toMatch(/Pushed below the shell.*is cut off by/)
    expect(details(found, 'clipped')).not.toMatch(/<a> "Skip to main content"/)
  })

  test('a fixed element inside a transformed box that clips is still reported', async ({
    page,
  }) => {
    const found = await issues(
      page,
      `<div style="transform:translateZ(0);overflow:hidden;width:200px;height:100px">
         <span style="position:fixed;left:150px;top:10px;white-space:nowrap">Cut by its holder</span>
       </div>`
    )
    expect(details(found, 'clipped')).toMatch(/Cut by its holder.*is cut off by/)
  })

  const sheet = (bodyWidth: string, line: string) => `
    <div data-slot="detail-sheet" style="position:fixed;right:0;top:0;width:400px;height:300px;overflow:clip">
      <div data-slot="detail-sheet-body" style="height:260px;width:${bodyWidth};overflow:auto">
        ${Array.from({ length: 30 }, (_, i) => `<p style="margin:0;height:20px">Fact ${i}</p>`).join('')}
        ${line}
      </div>
    </div>`

  test('text below the fold of a scrolling sheet body is not cut by the sheet', async ({
    page,
  }) => {
    expect(details(await issues(page, sheet('400px', '')), 'clipped')).toBe('')
  })

  test('a scrolling body wider than its sheet still reports the text the sheet cuts', async ({
    page,
  }) => {
    const found = await issues(page, sheet('600px', ''))
    // The scroller's own view runs 200 px past the sheet: Fact 0 (in view)
    // reaches past the sheet's edge, Fact 29 (below the fold) does not count.
    expect(details(found, 'clipped')).toMatch(/Fact 0.*is cut off by <div data-slot=detail-sheet>/)
    expect(details(found, 'clipped')).not.toMatch(/Fact 29/)
  })

  test('text a box cuts inside the sheet body is still reported', async ({ page }) => {
    const found = await issues(
      page,
      sheet(
        '400px',
        '<div style="width:100px;overflow:hidden;white-space:nowrap">A long value the box cuts off</div>'
      )
    )
    expect(details(found, 'clipped')).toMatch(/A long value the box cuts off.*cuts its text off/)
  })

  const iconButton = (label: string) => `
    <button class="touch" style="display:inline-flex;align-items:center;justify-content:center;gap:8px;width:36px;height:36px;padding:0">
      <svg width="20" height="20" aria-hidden="true"><rect width="20" height="20" /></svg>
      ${label}
    </button>`

  // The phone touch area (a ::before 4 px past each side) widens the button's
  // scroll box; only a label that is drawn can spill.
  test('an icon button named only for screen readers draws no text to spill', async ({ page }) => {
    const found = await issues(page, iconButton('<span class="sr-only">Open sidebar</span>'))
    expect(details(found, 'clipped')).toBe('')
  })

  test('a visible label that spills out of its button is still reported', async ({ page }) => {
    const found = await issues(
      page,
      iconButton(
        '<span style="white-space:nowrap">Override</span><span class="sr-only">Open sidebar</span>'
      )
    )
    expect(details(found, 'clipped')).toMatch(/Override.*text spills out of the control/)
  })

  test('decorative aria-hidden text that a box cuts is still reported', async ({ page }) => {
    const found = await issues(
      page,
      '<span aria-hidden="true" style="display:block;width:20px;overflow:hidden;white-space:nowrap">99 percent</span>'
    )
    expect(details(found, 'clipped')).toMatch(/99 percent.*cuts its text off/)
  })
})
