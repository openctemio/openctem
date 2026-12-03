import { test, expect } from '@playwright/test'
import { walkLayer } from '../helpers/layout-breaks'
import { findBreaks } from '../helpers/text-breaks'

/**
 * The detail sheet is checked inside, not only on its first view (owner
 * report 2026-12-03): the sensor drawer's second tab, one folded section
 * opened, held a 28 px square button whose label "Override" ran past it and
 * past the section's clipping edge ("Overrid"). The sheet's first view was
 * clean, so the pass that only opened the sheet found nothing.
 *
 * A static sheet with two tabs, the second holding a folded section: the
 * first-view check is quiet, walkLayer opens the tab and the section and
 * flags the cut label, and a section whose button is sized for its label is
 * quiet.
 */

const sheet = (
  buttonWidth: string
) => `<!doctype html><html><body style="margin:0;font:14px sans-serif">
<div role="dialog" data-slot="sheet-content" style="position:fixed;right:0;top:0;width:420px;height:100vh;overflow:hidden">
  <div role="tablist">
    <button role="tab" aria-selected="true" id="t1">Overview</button>
    <button role="tab" aria-selected="false" id="t2">Tool settings</button>
  </div>
  <div id="p1">Status: online</div>
  <div id="p2" hidden>
    <button data-slot="accordion-trigger" aria-expanded="false" id="fold">asn options</button>
    <div id="content" hidden style="overflow:hidden;width:380px;padding:0 12px">
      <div style="display:flex;gap:8px;align-items:flex-start">
        <span style="flex:1;min-width:0">Other announced ranges, a long option name</span>
        <button style="flex-shrink:0;width:${buttonWidth};display:inline-flex;white-space:nowrap;gap:6px">
          <svg width="14" height="14"></svg><span>Override</span>
        </button>
      </div>
    </div>
  </div>
</div>
<script>
  const t1 = document.getElementById('t1'), t2 = document.getElementById('t2')
  t2.onclick = () => { t2.setAttribute('aria-selected','true'); t1.setAttribute('aria-selected','false');
    document.getElementById('p1').hidden = true; document.getElementById('p2').hidden = false }
  document.getElementById('fold').onclick = (e) => { e.currentTarget.setAttribute('aria-expanded','true');
    document.getElementById('content').hidden = false }
</script>
</body></html>`

const SCOPE = '[role=dialog], [data-slot="sheet-content"]'

test.describe('layout-break detector: inside a detail sheet', { tag: ['@shell'] }, () => {
  test('the first view alone misses the cut label', async ({ page }) => {
    // A 28 px square holding "Override": the label runs out of it, and the
    // last pixels of it past the section's edge are cut.
    await page.setContent(sheet('28px'))
    expect((await findBreaks(page, { scope: SCOPE })).clipped).toEqual([])
  })

  test('walkLayer opens the tab and the section and flags it', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.setContent(sheet('28px'))
    const found = await walkLayer(page, SCOPE, false)
    expect(found.clipped.join('\n')).toMatch(/\[Tool settings > asn options\].*Override/)
  })

  test('is quiet when the button holds its label', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await page.setContent(sheet('auto'))
    const found = await walkLayer(page, SCOPE, false)
    expect(found.clipped).toEqual([])
  })
})
