import fs from 'fs'
import type { Page } from '@playwright/test'
import { expect } from '@playwright/test'
import { checkScrollEnd } from './scroll-end'

/**
 * Page anatomy checks, shared by every Playwright suite that walks pages: the
 * tenant app's (specs/31-page-rhythm) and the platform console's
 * (console/specs). One probe and one set of rules, so the two apps cannot
 * drift: the page's blocks sit in a PageStack, block gaps follow the spacing
 * tokens read from the page (--sp-page, 24px; --sp-section, 16px from the
 * header to its tabs), one tab row, metric strips, chips, no sideways
 * scroll, no render error. The rules are described at the top of
 * specs/31-page-rhythm.spec.ts.
 */

const NAME_MIN_1440 = 160

/**
 * Rows with controls of different heights that are still open, per
 * "route@width" (probeRowMix). The list only shrinks: each entry names the
 * owner of the fix. A route that is not listed may have none.
 */
const ROW_MIX_DEBT: Record<string, number> = {
  // A wrapped toolbar: its second line's controls sit on another centre line.
  '/attack-surface/exposures@1440': 1,
  // The "SLA due in 72 hours" toggle (28) beside the Display menu (32).
  '/my-work@1440': 1,
}

type Probe = {
  /** The spacing tokens as the page resolves them (src/styles/theme.css). */
  pageGap: number
  tightGap: number
  /** Icon-only buttons (an icon, no visible text) that are not square. */
  oblongIconButtons: { name: string; width: number; height: number }[]
  stack: boolean
  pairs: { from: string; to: string; gap: number }[]
  tabRows: number
  rowFilterSegmented: string[]
  strips: {
    tiles: number
    interactive: number
    overflowX: boolean
    maxPhoneRows: number
    rows: number
  }[]
  tabStrips: { icons: number; count: number; iconSizes: number[]; clipped: string[] }[]
  wrappedChips: string[]
  middotChips: string[]
  emptyPagination: boolean
  nameColumns: { header: string; width: number }[]
  /**
   * Header rows of every table: height, whether the header cells are filled
   * with anything but the surface the table sits on (a tint), and whether the
   * header's bottom rule is drawn and stronger than the rules between rows.
   */
  tableHeads: { height: number; tinted: boolean; rule: boolean; ruleStronger: boolean }[]
  /** Raw `{{placeholder}}` text anywhere in main. */
  rawTemplates: boolean
  pageOverflowX: boolean
  restingSave: string[]
  handDenied: boolean
}

export async function probe(page: Page, allTables = false): Promise<Probe> {
  return page.evaluate((allTables: boolean) => {
    const main = document.querySelector('main') ?? document.body
    const tokenPx = (name: string) => {
      const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim()
      const rem = parseFloat(getComputedStyle(document.documentElement).fontSize)
      if (v.endsWith('rem')) return parseFloat(v) * rem
      if (v.endsWith('px')) return parseFloat(v)
      return Number.NaN
    }
    const overlay = (el: Element) =>
      !!el.closest('[role=dialog],[data-slot=sheet-content],[data-radix-popper-content-wrapper]')
    const shown = (el: Element) => {
      const r = el.getBoundingClientRect()
      const s = getComputedStyle(el)
      return r.width > 1 && r.height > 1 && s.visibility !== 'hidden' && s.display !== 'none'
    }
    const stack = main.querySelector('[data-slot="page-stack"]')
    const name = (el: Element) => el.getAttribute('data-slot') || el.tagName.toLowerCase()

    // Blocks: the stack's shown children, nested stacks flattened.
    const blocks: Element[] = []
    const walk = (el: Element) => {
      for (const c of Array.from(el.children)) {
        const cs = getComputedStyle(c)
        if (cs.display === 'contents') {
          walk(c)
          continue
        }
        if (cs.position === 'fixed' || cs.position === 'absolute' || !shown(c)) continue
        if (c.getAttribute('data-slot') === 'page-stack') walk(c)
        else blocks.push(c)
      }
    }
    if (stack) walk(stack)
    // In reading order on screen: a block a phone moves with `order` (a list's
    // tiles after its rows) is paired with the blocks it now sits between.
    blocks.sort((x, y) => x.getBoundingClientRect().top - y.getBoundingClientRect().top)
    const pairs = []
    for (let i = 1; i < blocks.length; i++) {
      const a = blocks[i - 1].getBoundingClientRect()
      const b = blocks[i].getBoundingClientRect()
      if (b.top < a.bottom - 1) continue // side by side (a grid of blocks)
      pairs.push({
        from: name(blocks[i - 1]),
        to: name(blocks[i]),
        gap: Math.round(b.top - a.bottom),
      })
    }

    const strips = Array.from(
      main.querySelectorAll('nav[data-slot="page-tabs"], [role="tablist"]')
    ).filter((n) => shown(n) && !overlay(n))
    const pageRows = strips.filter((n) => !n.closest('[data-slot=card]'))
    const tabStrips = strips.map((n) => {
      const items = Array.from(
        n.matches('nav') ? n.querySelectorAll(':scope > a') : n.querySelectorAll('[role=tab]')
      ).filter(shown)
      const nr = n.getBoundingClientRect()
      const fadeEnd = n.getAttribute('data-fade-end') === 'true'
      const fadeStart = n.getAttribute('data-fade-start') === 'true'
      return {
        count: items.length,
        icons: items.filter((x) => x.querySelector('svg')).length,
        iconSizes: items
          .map((x) => x.querySelector('svg')?.getBoundingClientRect().width ?? 0)
          .filter((w) => w > 0)
          .map(Math.round),
        // Every page tab strip is one swipe row (owner rule 2026-11-21): a tab
        // past an edge is allowed only where that edge shows its fade.
        clipped: items
          .filter((x) => {
            const r = x.getBoundingClientRect()
            return (r.right > nr.right + 1 && !fadeEnd) || (r.left < nr.left - 1 && !fadeStart)
          })
          .map((x) => (x.textContent ?? '').trim()),
      }
    })
    // A SegmentedLens on a page (the control that used to filter rows); radio
    // and toggle groups in forms and wizards are inputs, not row filters. No
    // lens is exempt: a lens that switches between routes is a second tab
    // level (owner rule 2026-11-24: one tab level per screen).
    const rowFilterSegmented = Array.from(main.querySelectorAll('[data-testid="segmented-lens"]'))
      .filter((n) => shown(n) && !overlay(n))
      .map((n) => n.getAttribute('aria-label') ?? '')

    const metricStrips = Array.from(main.querySelectorAll('[data-slot="metric-strip"]'))
      .filter(shown)
      .map((dl) => {
        const tiles = Array.from(dl.children)
        // A tile that says why there is no figure ("Not measured") has nothing to open.
        const figures = tiles.filter((t) => t.getAttribute('data-state') !== 'not-measured')
        return {
          tiles: figures.length,
          interactive: figures.filter((t) => t.matches('a[href], button')).length,
          overflowX: dl.scrollWidth > dl.clientWidth + 1,
          // A detailed strip of five (or an odd count) takes three phone rows.
          maxPhoneRows: dl.hasAttribute('data-detailed') && tiles.length === 5 ? 3 : 2,
          rows: new Set(tiles.map((t) => Math.round(t.getBoundingClientRect().top))).size,
        }
      })

    const chips = Array.from(
      main.querySelectorAll(
        '[data-slot=badge],[data-slot=health-status],[data-slot=status-lozenge],[data-slot=signal-chip]'
      )
    ).filter((e) => shown(e) && !overlay(e))
    const wrappedChips = chips
      .filter((e) => {
        const cs = getComputedStyle(e)
        const line = parseFloat(cs.lineHeight) || parseFloat(cs.fontSize) * 1.5
        // The box height includes the border: a one-line bordered chip with
        // leading-none (SignalChip, 22px) is not a wrapped one.
        const pad =
          parseFloat(cs.paddingTop) +
          parseFloat(cs.paddingBottom) +
          (parseFloat(cs.borderTopWidth) || 0) +
          (parseFloat(cs.borderBottomWidth) || 0)
        return e.getBoundingClientRect().height > line * 1.5 + pad + 2
      })
      .map((e) => (e.textContent ?? '').trim())
    const middotChips = chips
      .filter((e) => /\s·\s/.test(e.textContent ?? ''))
      .map((e) => (e.textContent ?? '').trim())

    const nameColumns = Array.from(main.querySelectorAll('table thead th'))
      .filter(
        (th) => shown(th) && /^(name|title|asset|finding)$/i.test((th.textContent ?? '').trim())
      )
      .map((th) => ({
        header: (th.textContent ?? '').trim(),
        width: Math.round(th.getBoundingClientRect().width),
      }))

    // Tables: header row 36 (32 compact), no fill of its own, one bottom rule
    // stronger than the rules between rows. The fill is compared with the
    // surface the table sits on (the page, or a card), not with the body.
    const rgb = (c: string): number[] | null => {
      const ctx = document.createElement('canvas').getContext('2d')
      if (!ctx || !c) return null
      ctx.fillStyle = CSS.supports('color', c) ? c : '#000'
      ctx.fillRect(0, 0, 1, 1)
      const [r, g, bl, al] = ctx.getImageData(0, 0, 1, 1).data
      return al === 0 ? null : [r, g, bl]
    }
    const lum = (c: number[]) => {
      const f = (v: number) => {
        const x = v / 255
        return x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4
      }
      return 0.2126 * f(c[0]) + 0.7152 * f(c[1]) + 0.0722 * f(c[2])
    }
    const contrast = (a: number[], b: number[]) => {
      const [x, y] = [lum(a), lum(b)].sort((m, n) => n - m)
      return (x + 0.05) / (y + 0.05)
    }
    const surfaceOf = (el: Element) => {
      for (let e = el.parentElement; e; e = e.parentElement) {
        const c = getComputedStyle(e).backgroundColor
        if (c && c !== 'transparent' && c !== 'rgba(0, 0, 0, 0)') return c
      }
      return getComputedStyle(document.body).backgroundColor
    }
    const ruleOf = (tr: Element | null) => {
      if (!tr) return null
      const cs = getComputedStyle(tr)
      return parseFloat(cs.borderBottomWidth) > 0 ? rgb(cs.borderBottomColor) : null
    }
    // Every table, or (tenant app, until its raw tables move to the kit) the
    // shared DataTable's.
    const tableHeads = Array.from(
      main.querySelectorAll(allTables ? 'table thead tr' : '[data-scroll-mode] table thead tr')
    )
      .filter((tr) => shown(tr) && tr.querySelector('th'))
      .map((tr) => {
        const table = tr.closest('table') as HTMLTableElement
        const th = tr.querySelector('th') as HTMLElement
        const surface = rgb(surfaceOf(table)) ?? [255, 255, 255]
        const fill = rgb(getComputedStyle(th).backgroundColor)
        const headRule = ruleOf(tr)
        const rowRule = ruleOf(table.querySelector('tbody tr:not(:last-child)'))
        return {
          height: Math.round(tr.getBoundingClientRect().height),
          tinted: fill !== null && contrast(fill, surface) > 1.01,
          rule: headRule !== null,
          ruleStronger:
            headRule !== null &&
            (rowRule === null || contrast(headRule, surface) > contrast(rowRule, surface)),
        }
      })
    const rawTemplates = /\{\{[^}]*\}\}/.test(main.textContent ?? '')

    return {
      tableHeads,
      rawTemplates,
      oblongIconButtons: Array.from(
        document.querySelectorAll<HTMLElement>(
          'header button, main button, header a[data-slot=button], main a[data-slot=button]'
        )
      )
        .filter((b) => {
          const r = b.getBoundingClientRect()
          return (
            r.width > 0 &&
            r.height > 0 &&
            // a select trigger with no value yet is not an icon button
            b.getAttribute('role') !== 'combobox' &&
            b.querySelector('svg') &&
            !(b.innerText ?? '').trim()
          )
        })
        .map((b) => {
          const r = b.getBoundingClientRect()
          return {
            name: b.getAttribute('aria-label') ?? b.title ?? '',
            width: Math.round(r.width),
            height: Math.round(r.height),
          }
        })
        .filter((b) => Math.abs(b.width - b.height) > 1),
      pageGap: tokenPx('--sp-page'),
      tightGap: tokenPx('--sp-section'),
      stack: !!stack,
      pairs,
      tabRows: pageRows.length,
      rowFilterSegmented,
      strips: metricStrips,
      tabStrips,
      wrappedChips,
      middotChips,
      emptyPagination: /Page 1 of 0|Showing 0\s*(?:[-–]|to)\s*0 of 0/.test(main.textContent ?? ''),
      nameColumns,
      pageOverflowX: document.documentElement.scrollWidth > window.innerWidth + 1,
      restingSave: Array.from(main.querySelectorAll('button'))
        .filter((b) => shown(b) && !overlay(b) && !b.closest('[data-slot=settings-save-bar]'))
        .map((b) => (b.textContent ?? '').trim())
        .filter((label) =>
          /^(Save( changes| policy| settings| preferences)?|Lưu( thay đổi| tùy chọn)?)$/i.test(
            label
          )
        ),
      handDenied: /Insufficient permissions|Access Denied/.test(main.textContent ?? ''),
    }
  }, allTables)
}

/** One control of a row: its accessible name (or tag) and its drawn box. */
export type RowControl = { name: string; height: number; centre: number; font?: number }
/** A row whose controls differ in height or do not share one centre line. */
export type MixedRow = { row: string; controls: RowControl[] }

/**
 * Controls side by side in one row are drawn at one height on one centre
 * line ("Sizes" in docs/ui-style-contract.md: every control in a row the same
 * height). A row is the controls of one container (a list toolbar, a page or
 * card header, a form row, a bulk bar, the app header; otherwise the widest
 * ancestor that is still one line high) whose boxes overlap vertically.
 * Controls: buttons, button-like links, text fields, selects and comboboxes.
 * Not compared: checkboxes, radios and switches, text links, what sits inside
 * a chip (its remove button), a button placed over a field (a search field's
 * clear button), and controls of different table cells.
 *
 * `fonts` (the layout matrix's sizeMismatch): the row also fails when its
 * buttons, or its fields, differ in font size. Buttons and fields are compared
 * apart: below 768 px a field keeps 16 px text so a phone never zooms into it,
 * beside 13 px buttons ("Sizes" in docs/ui-style-contract.md).
 */
export async function probeRowMix(page: Page, opts: { fonts?: boolean } = {}): Promise<MixedRow[]> {
  return page.evaluate((fonts) => {
    const TOL = 0.5
    const CONTAINERS = [
      '[data-slot=list-toolbar-region]',
      '[data-slot=list-toolbar]',
      '[data-slot=page-header]',
      '[data-slot=card-header]',
      '[data-slot=bulk-action-bar]',
      '[data-slot=settings-save-bar]',
      '[data-slot=dialog-footer]',
      '[role=toolbar]',
      'header',
    ].join(',')
    const STOP = 'td,th,[role=cell],[role=gridcell],[role=columnheader],[role=row],li,main,body'
    const overlay = (el: Element) =>
      !!el.closest('[role=dialog],[data-slot=sheet-content],[data-radix-popper-content-wrapper]')
    const shown = (el: Element) => {
      const r = el.getBoundingClientRect()
      const s = getComputedStyle(el)
      return (
        r.width > 1 &&
        r.height > 1 &&
        s.visibility !== 'hidden' &&
        s.display !== 'none' &&
        s.opacity !== '0' &&
        !el.closest('[aria-hidden=true],.sr-only')
      )
    }
    const rawControls = Array.from(
      document.querySelectorAll<HTMLElement>(
        [
          'button',
          '[role=button]',
          'a[data-slot=button]',
          '[role=combobox]',
          'select',
          'input:not([type=checkbox]):not([type=radio]):not([type=hidden]):not([type=range]):not([type=file])',
        ].join(',')
      )
    ).filter((el) => {
      if (!shown(el) || overlay(el)) return false
      if (el.matches('[role=checkbox],[role=radio],[role=switch],[role=tab],[role=menuitem]'))
        return false
      if (el.closest('[data-slot=checkbox],[data-slot=switch],[data-slot=radio-group-item]'))
        return false
      // A link-styled button is a text link, and so is a bare button around
      // text (no kit slot, no border, no fill: a list row's title).
      if (el.getAttribute('data-variant') === 'link') return false
      const cs = getComputedStyle(el)
      if (
        el.tagName === 'BUTTON' &&
        !el.hasAttribute('data-slot') &&
        (el.innerText ?? '').trim() !== '' &&
        parseFloat(cs.borderTopWidth) === 0 &&
        /rgba\(0, 0, 0, 0\)|transparent/.test(cs.backgroundColor)
      )
        return false
      // Inside a chip (its remove button) or over a field (a clear button).
      if (
        el.closest(
          '[data-testid^=filter-chip],[data-slot=locked-chip],[data-slot=badge],[data-slot=signal-chip],[data-slot=status-lozenge],[data-slot=list-search-end]'
        )
      )
        return false
      if (getComputedStyle(el).position === 'absolute') return false
      // A control nested in another control counts once (the outer one).
      const outer = el.parentElement?.closest('button,[role=button],a[data-slot=button]')
      if (outer && outer !== el) return false
      return true
    })
    // A bordered group is one control (a filter select with its clear
    // button, a view switcher's or the Basic | Query switch's segments):
    // measured by its box.
    const GROUPS =
      '[data-slot=filter-select],[data-slot=view-switcher],[data-slot=list-search-mode]'
    const seen = new Set<HTMLElement>()
    const controls = rawControls
      .map((el) => el.closest<HTMLElement>(GROUPS) ?? el)
      .filter((el) => (seen.has(el) ? false : (seen.add(el), true)))
    const label = (el: Element) => {
      const n =
        el.getAttribute('aria-label') ||
        (el as HTMLElement).innerText?.trim().split('\n')[0] ||
        el.getAttribute('placeholder') ||
        el.getAttribute('title') ||
        ''
      const tag = el.getAttribute('data-slot') || el.tagName.toLowerCase()
      return `${tag}${n ? ` "${n.slice(0, 40)}"` : ''}`
    }
    const containerOf = (el: Element): Element => {
      const named = el.parentElement?.closest(CONTAINERS)
      const stop = el.parentElement?.closest(STOP)
      // A table cell, a list item or a row ends the search before a far-away container.
      if (named && !(stop && named.contains(stop))) return named
      // Otherwise the widest ancestor that is still one line high.
      let c: Element = el.parentElement ?? document.body
      const h = el.getBoundingClientRect().height
      while (c.parentElement && !c.matches(STOP) && !c.parentElement.matches(STOP)) {
        const ph = c.parentElement.getBoundingClientRect().height
        if (ph > h * 1.5 + 8) break
        c = c.parentElement
      }
      return c
    }
    const byContainer = new Map<Element, HTMLElement[]>()
    for (const el of controls) {
      const c = containerOf(el)
      byContainer.set(c, [...(byContainer.get(c) ?? []), el])
    }
    const describe = (c: Element) => {
      const slot = c.getAttribute('data-slot')
      if (slot) return slot
      const id = c.id ? `#${c.id}` : ''
      const lab = c.getAttribute('aria-label')
      return `${c.tagName.toLowerCase()}${id}${lab ? ` "${lab}"` : ''}`
    }
    const out: { row: string; controls: { name: string; height: number; centre: number }[] }[] = []
    for (const [c, els] of byContainer) {
      if (els.length < 2) continue
      // The matrix's row check: a fact list (<dl>) lays its facts out by
      // their own rules (a long value goes under its label); it is not a
      // toolbar row.
      if (fonts && c.matches('dl')) continue
      const boxes = els
        .map((el) => ({ el, r: el.getBoundingClientRect() }))
        .sort((a, b) => a.r.top - b.r.top)
      // Rows: controls whose boxes overlap vertically (transitively).
      const rows: (typeof boxes)[] = []
      for (const b of boxes) {
        const row = rows.find((rw) =>
          rw.some((o) => b.r.top < o.r.bottom - 1 && b.r.bottom > o.r.top + 1)
        )
        if (row) row.push(b)
        else rows.push([b])
      }
      for (const rw of rows) {
        if (rw.length < 2) continue
        const hs = rw.map((b) => b.r.height)
        const cs = rw.map((b) => b.r.top + b.r.height / 2)
        const spread = (xs: number[]) => Math.max(...xs) - Math.min(...xs)
        // The size of the text the control shows: its field's, or its first
        // visible text's (a segmented group or a button wraps its label in
        // boxes of their own; the outer box's size says nothing).
        // The first text the control shows (not a label read to assistive
        // technology only: an icon button's sr-only name).
        const textHost = (el: Element): Element | null => {
          const w = document.createTreeWalker(el, NodeFilter.SHOW_TEXT)
          for (let n = w.nextNode(); n; n = w.nextNode()) {
            const host = n.parentElement
            if (!host || !(n.textContent ?? '').trim() || !shown(host)) continue
            // A label folded away (font-size 0, as a phone page header draws
            // its buttons as icons) draws nothing.
            if (parseFloat(getComputedStyle(host).fontSize) === 0) continue
            const range = document.createRange()
            range.selectNodeContents(n)
            if (range.getBoundingClientRect().width < 1) continue
            return host
          }
          return null
        }
        const fontOf = (el: Element) => {
          if (el.matches('input,select,textarea')) return parseFloat(getComputedStyle(el).fontSize)
          const input = el.querySelector('input')
          if (input) return parseFloat(getComputedStyle(input).fontSize)
          return parseFloat(getComputedStyle(textHost(el) ?? el).fontSize)
        }
        const isField = (el: Element) =>
          el.matches('input,select,textarea,[data-slot=list-search],[data-slot=select-trigger]') ||
          !!el.querySelector('input')
        // Text size only where there is text: an icon-only button has none.
        // A heading that opens a menu (a queue's name) is set as a heading,
        // not as a control.
        const texted = rw.filter(
          (b) => !b.el.closest('h1,h2,h3,h4') && (isField(b.el) || textHost(b.el) !== null)
        )
        const fontsDiffer =
          fonts &&
          [texted.filter((b) => isField(b.el)), texted.filter((b) => !isField(b.el))].some(
            (g) => g.length > 1 && spread(g.map((b) => fontOf(b.el))) > TOL
          )
        if (spread(hs) <= TOL && spread(cs) <= TOL && !fontsDiffer) continue
        rw.sort((a, b) => a.r.left - b.r.left)
        out.push({
          row: `${describe(c)} at y=${Math.round(rw[0].r.top)}`,
          controls: rw.map((b) => ({
            name: label(b.el),
            height: Math.round(b.r.height * 10) / 10,
            centre: Math.round((b.r.top + b.r.height / 2) * 10) / 10,
            ...(fonts ? { font: fontOf(b.el) } : {}),
          })),
        })
      }
    }
    return out
  }, !!opts.fonts)
}

/** `list-toolbar at y=488: dropdown-menu-trigger "Views" 32px @504, button "Refresh" 36px @504` */
export function formatMixedRow(m: MixedRow): string {
  const parts = m.controls.map(
    (c) => `${c.name} ${c.height}px @${c.centre}${c.font ? ` ${c.font}px text` : ''}`
  )
  return `${m.row}: ${parts.join(', ')}`
}

export async function checkAt(
  page: Page,
  route: string,
  width: number,
  ownLayoutRoutes: RegExp[] = [],
  opts: { rowMix?: boolean; allTables?: boolean; scrollEnd?: boolean } = {}
) {
  await page.setViewportSize({ width, height: width < 600 ? 844 : 900 })
  // Let a resize settle (the tab strip re-measures what fits).
  await page.waitForTimeout(300)
  const r = await probe(page, opts.allTables)
  const at = `${route} at ${width}px`

  const ownLayout = ownLayoutRoutes.some((re) => re.test(route.split('?')[0]))
  if (!ownLayout) expect(r.stack, `${at}: the page's blocks sit in a PageStack`).toBe(true)
  expect(r.pageGap, `${at}: --sp-page resolves to a length`).toBeGreaterThan(0)
  expect(r.tightGap, `${at}: --sp-section resolves to a length`).toBeGreaterThan(0)
  for (const p of ownLayout ? [] : r.pairs) {
    // Route tabs (page-tabs) and in-page tabs (tabs) both sit 16px under the
    // header. The lead row (page-lead) sits 16px under the tabs, 8px under a
    // header without tabs, and 16px above what follows it.
    const tabs = (name: string) => name === 'page-tabs' || name === 'tabs'
    const want =
      p.from === 'page-header' && p.to === 'page-lead'
        ? r.tightGap / 2
        : (p.from === 'page-header' && tabs(p.to)) ||
            (tabs(p.from) && p.to === 'page-lead') ||
            p.from === 'page-lead'
          ? r.tightGap
          : r.pageGap
    expect
      .soft(Math.abs(p.gap - want), `${at}: ${p.from} -> ${p.to} is ${p.gap}px, want ${want}px`)
      .toBeLessThanOrEqual(1)
  }
  expect.soft(r.oblongIconButtons, `${at}: icon-only buttons are squares`).toEqual([])
  if (opts.rowMix) {
    const mixed = await probeRowMix(page)
    if (process.env.ROWMIX_OUT) {
      fs.appendFileSync(process.env.ROWMIX_OUT, JSON.stringify({ route, width, mixed }) + '\n')
    }
    const key = `${route.split('?')[0].replace(/\/[0-9a-f-]{36}(?=\/|$)/g, '/{id}')}@${width}`
    expect
      .soft(
        mixed.length,
        `${at}: controls in one row share one height and centre (allowed ${ROW_MIX_DEBT[key] ?? 0}):\n` +
          mixed.map(formatMixedRow).join('\n')
      )
      .toBeLessThanOrEqual(ROW_MIX_DEBT[key] ?? 0)
  }
  expect.soft(r.tabRows, `${at}: one tab row per page`).toBeLessThanOrEqual(1)
  expect
    .soft(
      r.rowFilterSegmented,
      `${at}: one tab level per screen: no segmented control switches routes or rows under the tabs (a row filter is a filter token)`
    )
    .toEqual([])
  for (const s of r.tabStrips) {
    expect.soft([0, s.count], `${at}: every tab has an icon or none has`).toContain(s.icons)
    for (const w of s.iconSizes) expect.soft(w, `${at}: tab icons are 16px`).toBe(16)
    expect.soft(s.clipped, `${at}: no tab label is cut at the strip's edge`).toEqual([])
  }
  for (const s of r.strips) {
    expect.soft(s.tiles, `${at}: at most five tiles`).toBeLessThanOrEqual(5)
    expect.soft(s.interactive, `${at}: every tile is a link or a filter toggle`).toBe(s.tiles)
    expect.soft(s.overflowX, `${at}: the strip never scrolls sideways`).toBe(false)
    if (width < 640)
      expect.soft(s.rows, `${at}: at most two rows on a phone`).toBeLessThanOrEqual(s.maxPhoneRows)
  }
  expect.soft(r.wrappedChips, `${at}: chips stay on one line`).toEqual([])
  expect.soft(r.middotChips, `${at}: no " · " inside a chip`).toEqual([])
  expect.soft(r.emptyPagination, `${at}: no pagination on an empty list`).toBe(false)
  if (width >= 1440) {
    for (const c of r.nameColumns) {
      expect
        .soft(c.width, `${at}: the ${c.header} column is ${c.width}px wide`)
        .toBeGreaterThanOrEqual(NAME_MIN_1440)
    }
  }
  expect.soft(r.pageOverflowX, `${at}: no horizontal page scroll`).toBe(false)
  for (const h of r.tableHeads) {
    expect
      .soft([32, 33, 36, 37], `${at}: a table header row is 36 (32 compact) + 1`)
      .toContain(h.height)
    expect.soft(h.tinted, `${at}: a table header row has no background tint`).toBe(false)
    expect.soft(h.rule, `${at}: a table header row has a bottom rule`).toBe(true)
    expect
      .soft(h.ruleStronger, `${at}: the header rule is stronger than the rules between rows`)
      .toBe(true)
  }
  expect.soft(r.rawTemplates, `${at}: no raw {{placeholder}} text`).toBe(false)
  const path = route.split('?')[0]
  // Tenant settings and account pages, and the console's System settings pages.
  if (/^\/(settings|account|system)(\/|$)/.test(path)) {
    expect.soft(r.restingSave, `${at}: a settings form saves through SettingsSaveBar`).toEqual([])
  }
  expect.soft(r.handDenied, `${at}: a refusal is the shared access notice`).toBe(false)
  // Last: it scrolls the page to its end and back.
  if (opts.scrollEnd) await checkScrollEnd(page, at)
}

export async function open(page: Page, route: string): Promise<boolean> {
  const errors: string[] = []
  page.on('pageerror', (e) => errors.push(e.message))
  page.on('console', (m) => {
    // A render error the server or React reports, not a failed request.
    if (
      m.type() === 'error' &&
      /server component|useTranslation\(\) from the server|hydrat|Minified React error/i.test(
        m.text()
      )
    )
      errors.push(m.text())
  })
  const res = await page.goto(route)
  expect(res?.status() ?? 200, `${route} answers without a server error`).toBeLessThan(500)
  await expect(page.locator('main').first()).toBeVisible({ timeout: 45_000 })
  await page.waitForLoadState('networkidle', { timeout: 20_000 }).catch(() => {})
  await expect(
    page.getByText('Something went wrong', { exact: true }),
    `${route} renders the page, not the error boundary`
  ).toHaveCount(0)
  expect(errors, `${route} renders without a page error`).toEqual([])
  // A route that redirects is checked under the page it lands on.
  return new URL(page.url()).pathname === route.split('?')[0]
}
