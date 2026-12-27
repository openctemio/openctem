import { test, expect, type Page } from '@playwright/test'
import { findTextSizes } from '../helpers/text-size'

/**
 * Self-test of the text size detectors (helpers/text-size.ts), from a
 * report that some text suddenly gets abnormally big: text with no
 * size class fell back to the browser's 16px beside 14px body text.
 */

async function at(p: Page, body: string, width = 1280) {
  await p.setViewportSize({ width, height: 900 })
  await p.setContent(
    `<!doctype html><html lang="en"><body style="margin:0;font:14px sans-serif"><main style="padding:16px">${body}</main></body></html>`
  )
  return findTextSizes(p)
}

test.describe('text size detectors', { tag: ['@shell'] }, () => {
  test('oversizeText: a paragraph that fell back to 16px is flagged', async ({ page }) => {
    const found = await at(page, '<p style="font-size:16px">Nothing to show here yet</p>')
    expect(found.oversizeText.join('\n')).toMatch(/"Nothing to show here yet" at 16px/)
  })

  test('oversizeText: quiet for body text, headings, a title slot, a figure role and a chart', async ({
    page,
  }) => {
    const found = await at(
      page,
      `<p>Body text</p>
       <p class="text-read" style="font-size:16px">Long text a person reads</p>
       <h2 style="font-size:20px">A heading</h2>
       <div data-slot="dialog-title" style="font-size:20px">A dialog title</div>
       <div class="text-figure" style="font-size:24px">1,204</div>
       <div data-raw-ok style="font-size:18px">Raw</div>
       <svg width="100" height="30"><text x="0" y="20" font-size="30">axis</text></svg>`
    )
    expect(found.oversizeText).toEqual([])
  })

  test('mixedSizes: a 16px label beside 14px text with no role is flagged, a 12px caption with a role is not', async ({
    page,
  }) => {
    const bad = await at(
      page,
      '<ul><li><span style="font-size:16px">Owner</span> <span>Jane</span></li></ul>'
    )
    expect(bad.mixedSizes.join('\n')).toMatch(/"Owner" 16px beside "Jane" 14px/)
    const ok = await at(
      page,
      '<ul><li><span>Owner</span> <span class="text-cap" style="font-size:12px">2 days ago</span></li></ul>'
    )
    expect(ok.mixedSizes).toEqual([])
  })
})
