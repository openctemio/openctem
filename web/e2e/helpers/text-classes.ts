import fs from 'fs'
import path from 'path'
import type { Page } from '@playwright/test'

/**
 * Detectors for defect classes the 2026-12-07 UI review found by eye while
 * the matrix stayed silent. They run inside findMatrixBreaks
 * (helpers/layout-matrix.ts) and are reported only (MATRIX_REPORT_ONLY) until
 * a sweep over every covered route has fixed or recorded what they find.
 *
 *   actionOverlap  in a table row, what the cell before a row-controls
 *                  column draws (its text) reaches into that column's box,
 *                  or into the buttons it draws: the queue's decision
 *                  buttons over "14 minutes a" on /findings/ready-to-close.
 *                  A row-controls column is `data-pinned-actions` or a
 *                  column of kind `actions` or `decisions`. Measured on the
 *                  drawn boxes, so it holds when neither cell clips
 *   tinyText       visible text whose computed font size times the scale of
 *                  every transform above it is under 12 px: the workflow
 *                  canvas at fit zoom drew its step cards at 6 to 8 px.
 *                  Text in svg (chart ticks) is left out
 *   rawI18n        body text that is an i18n template or key, not its
 *                  rendering: an ICU block (`{count, plural, ...}`,
 *                  `{kind, select, ...}`), or a dotted key
 *                  (`admin.versionCheck.error`) that has a camelCase segment
 *                  or is a key of the en catalog. Host names are all lower
 *                  case and no catalog key, so they pass. Code, mono text,
 *                  fields and `data-raw-ok` areas are left out
 *   blankName      a name cell (`data-column-kind=name` in a table body), a
 *                  phone or queue card title or a sheet, drawer or dialog
 *                  title that draws no text: the row, card or sheet has
 *                  nothing to read or click (a title hidden on purpose,
 *                  sr-only, is not drawn and is left out)
 *   brokenTokens   a code or mono value (an address, a variable name) split
 *                  over two lines between two letters or digits: the
 *                  redirect address drawn as "auth/callbac" over "k/google".
 *                  A break right after `.` `/` `_` `-` `:` is allowed, and so
 *                  is a run of letters and digits wider than its line (a
 *                  hash breaks where it must). brokenWords reads plain text
 *                  only; this kind joins it once its sweep is recorded
 *   ungroupedNumber a number of five or more digits drawn without grouping
 *                  ("2147483647" beside "2,147,483,647"): a word that is
 *                  only digits (a decimal part, a sign, a percent sign or a
 *                  unit of up to three letters may follow). Left out: code
 *                  and mono values, fields, `data-raw-ok` areas, <time>, id
 *                  columns, and digits inside a larger word (CVE-2024-12345,
 *                  #12345, v12345, a host or a path)
 */

export type TextClassBreaks = {
  actionOverlap: string[]
  tinyText: string[]
  rawI18n: string[]
  blankName: string[]
  brokenTokens: string[]
  ungroupedNumber: string[]
}

export const TEXT_CLASS_KINDS: (keyof TextClassBreaks)[] = [
  'actionOverlap',
  'tinyText',
  'rawI18n',
  'blankName',
  'brokenTokens',
  'ungroupedNumber',
]

/** The smallest text a person is asked to read, in CSS px after transforms. */
export const MIN_TEXT_PX = 12

let lowerKeys: string[] | null = null

/**
 * en catalog keys that are all lower case with three or more segments (a
 * camelCase key is caught by its shape alone).
 */
export function lowerCaseCatalogKeys(): string[] {
  if (lowerKeys) return lowerKeys
  const dir = path.resolve(__dirname, '../../src/lib/i18n/dictionaries/en')
  const out: string[] = []
  const walk = (o: unknown, prefix: string) => {
    if (!o || typeof o !== 'object') return
    for (const [k, v] of Object.entries(o)) {
      const key = prefix ? `${prefix}.${k}` : k
      if (typeof v === 'string') {
        if (/^[a-z]+(\.[a-z]+){2,}$/.test(key)) out.push(key)
      } else walk(v, key)
    }
  }
  for (const f of fs.readdirSync(dir))
    if (f.endsWith('.json')) walk(JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8')), '')
  lowerKeys = out
  return out
}

export async function findTextClasses(
  page: Page,
  { scope = 'main' }: { scope?: string } = {}
): Promise<TextClassBreaks> {
  return page.evaluate(
    ({ scope, keys, minPx }) => {
      const out: TextClassBreaks = {
        actionOverlap: [],
        tinyText: [],
        rawI18n: [],
        blankName: [],
        brokenTokens: [],
        ungroupedNumber: [],
      }
      const roots = Array.from(document.querySelectorAll(scope))
      if (!roots.length) return out
      const short = (s: string | null | undefined, n = 40) =>
        (s ?? '').replace(/\s+/g, ' ').trim().slice(0, n)
      // What a person sees: aria-hidden decoration is drawn all the same;
      // display, visibility, opacity and sr-only boxes hide.
      const unseen = (el: Element): boolean => {
        for (let a: Element | null = el; a; a = a.parentElement) {
          const cs = getComputedStyle(a)
          if (cs.display === 'none' || cs.visibility === 'hidden' || cs.opacity === '0') return true
          const r = a.getBoundingClientRect()
          if ((r.width <= 1 || r.height <= 1) && /hidden|clip/.test(cs.overflowX + cs.overflowY))
            return true
          if (cs.clip !== 'auto' && cs.clip !== '') return true
          if (/inset\(50%\)/.test(cs.clipPath)) return true
        }
        return false
      }
      const seen = (el: Element) => {
        const r = el.getBoundingClientRect()
        return r.width >= 1 && r.height >= 1 && !unseen(el)
      }
      const skeleton = (el: Element) =>
        !!el.closest('[data-slot*=skeleton],[class*=animate-pulse],[aria-busy="true"]')
      const range = document.createRange()
      const rectsOf = (n: Node) => {
        range.selectNodeContents(n)
        return Array.from(range.getClientRects()).filter((b) => b.width >= 1 && b.height >= 1)
      }
      /** Visible text nodes under `root` with their host element. */
      const textsOf = (root: Element) => {
        const found: { n: Text; host: Element }[] = []
        const tw = document.createTreeWalker(root, NodeFilter.SHOW_TEXT)
        for (let n = tw.nextNode(); n; n = tw.nextNode()) {
          const host = n.parentElement
          if (!host || !(n.textContent ?? '').trim()) continue
          if (host.closest('script,style,template,noscript')) continue
          if (!seen(host) || !rectsOf(n).length) continue
          found.push({ n: n as Text, host })
        }
        return found
      }
      const hostTexts = new Map<Element, { n: Text; host: Element }[]>()
      const allTexts = () => {
        const list: { n: Text; host: Element }[] = []
        for (const root of roots) {
          if (!hostTexts.has(root)) hostTexts.set(root, textsOf(root))
          list.push(...hostTexts.get(root)!)
        }
        return list
      }

      // ---- actionOverlap -------------------------------------------------
      const CONTROLS = new Set(['actions', 'decisions'])
      const isControls = (cell: Element) =>
        cell.hasAttribute('data-pinned-actions') ||
        CONTROLS.has(cell.getAttribute('data-column-kind') ?? '')
      const clipsX = (el: Element) => /hidden|clip/.test(getComputedStyle(el).overflowX)
      /** A text box cut to what the clipping boxes of its own cell leave. */
      const clipToCell = (b: DOMRect, host: Element, cell: Element) => {
        let left = b.left
        let right = b.right
        for (let a: Element | null = host; a; a = a.parentElement) {
          if (clipsX(a)) {
            const c = a.getBoundingClientRect()
            left = Math.max(left, c.left)
            right = Math.min(right, c.right)
          }
          if (a === cell) break
        }
        return right - left >= 1 ? { left, right, top: b.top, bottom: b.bottom } : null
      }
      const rowsOf = (root: Element): Element[][] => {
        const rows: Element[][] = []
        for (const tr of Array.from(root.querySelectorAll('tr'))) {
          const cells = Array.from(tr.children).filter(
            (c) => (c.tagName === 'TD' || c.tagName === 'TH') && seen(c)
          )
          if (cells.length > 1) rows.push(cells)
        }
        for (const r of Array.from(root.querySelectorAll('[role="row"]'))) {
          if (r.tagName === 'TR') continue
          const cells = Array.from(r.querySelectorAll('[role="cell"],[role="gridcell"]')).filter(
            (c) => c.closest('[role="row"]') === r && seen(c)
          )
          if (cells.length > 1) rows.push(cells)
        }
        return rows
      }
      const headerOf = (cell: Element) => {
        const id = cell.getAttribute('data-column-id')
        const table = cell.closest('table')
        const th =
          id && table ? table.querySelector(`th[data-column-id="${CSS.escape(id)}"]`) : null
        return short(th?.textContent, 24) || id || 'a column'
      }
      const rowName = (cells: Element[]) =>
        short(
          (
            cells.find((c) => c.getAttribute('data-column-kind') === 'name') ??
            cells.find((c) => short(c.textContent))
          )?.textContent,
          30
        )
      for (const root of roots) {
        for (const cells of rowsOf(root)) {
          for (let i = 0; i + 1 < cells.length; i++) {
            const ctl = cells[i + 1]
            const cell = cells[i]
            if (!isControls(ctl) || isControls(cell)) continue
            // The controls' box: the cell and every control it draws (a
            // button group wider than its column runs out of the cell).
            const cb = ctl.getBoundingClientRect()
            let left = cb.left
            let right = cb.right
            for (const b of Array.from(
              ctl.querySelectorAll('button,a[href],[role=button],[role=link]')
            )) {
              if (!seen(b)) continue
              const r = b.getBoundingClientRect()
              left = Math.min(left, r.left)
              right = Math.max(right, r.right)
            }
            let worst: { px: number; text: string } | null = null
            for (const { n, host } of textsOf(cell)) {
              for (const raw of rectsOf(n)) {
                const b = clipToCell(raw, host, cell)
                if (!b || b.bottom <= cb.top + 1 || b.top >= cb.bottom - 1) continue
                const px = Math.round(Math.min(b.right, right) - Math.max(b.left, left))
                if (px > 1 && (!worst || px > worst.px))
                  worst = { px, text: short(n.textContent, 30) }
              }
            }
            if (worst)
              out.actionOverlap.push(
                `${headerOf(cell)} of "${rowName(cells)}": "${worst.text}" runs ${worst.px}px into the ${ctl.getAttribute('data-column-kind') ?? 'actions'} column`
              )
          }
        }
      }

      // ---- tinyText ------------------------------------------------------
      const scaleCache = new Map<Element, number>()
      const scaleOf = (el: Element | null): number => {
        if (!el) return 1
        if (scaleCache.has(el)) return scaleCache.get(el)!
        const cs = getComputedStyle(el)
        let s = 1
        if (cs.transform && cs.transform !== 'none') {
          const m = new DOMMatrixReadOnly(cs.transform)
          s *= Math.hypot(m.a, m.b)
        }
        if (cs.scale && cs.scale !== 'none') s *= parseFloat(cs.scale) || 1
        const zoom = parseFloat((cs as CSSStyleDeclaration & { zoom?: string }).zoom ?? '1')
        if (zoom && zoom !== 1) s *= zoom
        const total = s * scaleOf(el.parentElement)
        scaleCache.set(el, total)
        return total
      }
      const tiny = new Map<string, number>()
      for (const { host } of allTexts()) {
        if (host.closest('svg') || skeleton(host)) continue
        const fs = parseFloat(getComputedStyle(host).fontSize) || 0
        const px = fs * scaleOf(host)
        if (px > 0 && px < minPx - 0.05) {
          const key = `"${short(host.textContent, 30)}" at ${px.toFixed(1)}px (${Math.round(fs)}px, scale ${scaleOf(host).toFixed(2)})`
          tiny.set(key, (tiny.get(key) ?? 0) + 1)
        }
      }
      // A canvas draws hundreds of tiny labels: a page reports its first 20.
      out.tinyText.push(...Array.from(tiny.keys()).slice(0, 20))
      if (tiny.size > 20) out.tinyText.push(`and ${tiny.size - 20} more texts under ${minPx}px`)

      // ---- rawI18n ---------------------------------------------------------
      const RAW_OK =
        'code,pre,kbd,samp,.font-mono,[class*="font-mono"],input,textarea,[data-raw-ok],[contenteditable="true"]'
      const ICU = /\{\s*[A-Za-z_]\w*\s*,\s*(plural|select|selectordinal)\s*,/
      const DOTTED = /(?:^|[\s"'(“])([a-z]+(?:\.[a-zA-Z]+){2,})(?=$|[\s"'),:;“”]|\.(?:\s|$))/g
      const keySet = new Set(keys)
      for (const { n, host } of allTexts()) {
        if (host.closest(RAW_OK)) continue
        const text = n.textContent ?? ''
        if (ICU.test(text)) {
          out.rawI18n.push(`template "${short(text, 60)}"`)
          continue
        }
        for (const m of text.matchAll(DOTTED)) {
          const key = m[1]
          if (/[A-Z]/.test(key) || keySet.has(key)) {
            out.rawI18n.push(`key "${short(key, 60)}" in "${short(text, 50)}"`)
            break
          }
        }
      }

      // ---- blankName -------------------------------------------------------
      const NAMED = [
        'tbody td[data-column-kind="name"]',
        '[role="row"] [role="cell"][data-column-kind="name"]',
        '[data-slot="mobile-card-title"]',
        '[data-slot="queue-card-title"]',
        '[data-slot="sheet-title"]',
        '[data-slot="drawer-title"]',
        '[data-slot="dialog-title"]',
      ].join(',')
      // The scope itself may be the title's sheet or dialog.
      for (const root of roots) {
        const list = [root, ...Array.from(root.querySelectorAll(NAMED))].filter((e) =>
          e.matches(NAMED)
        )
        for (const el of list) {
          if (!seen(el) || skeleton(el)) continue
          const drawn = textsOf(el).some(({ host }) => !host.closest('.sr-only'))
          if (drawn) continue
          const row = el.closest('tr,[role="row"]')
          const what =
            el.getAttribute('data-column-kind') === 'name'
              ? `name cell of row ${row?.getAttribute('data-row-id') ?? Array.from(row?.parentElement?.children ?? []).indexOf(row as Element) + 1}`
              : el.getAttribute('data-slot')
          out.blankName.push(`${what} draws no text`)
        }
      }

      // ---- brokenTokens ----------------------------------------------------
      const TOKEN = 'code,pre,kbd,samp,.font-mono,[class*="font-mono"],[data-token]'
      /** The content width of the block that lays out a node's lines. */
      const lineWidth = (host: Element) => {
        let a: Element | null = host
        while (a && /^inline/.test(getComputedStyle(a).display)) a = a.parentElement
        if (!a) return Infinity
        const cs = getComputedStyle(a)
        return (
          a.getBoundingClientRect().width -
          (parseFloat(cs.paddingLeft) || 0) -
          (parseFloat(cs.paddingRight) || 0) -
          (parseFloat(cs.borderLeftWidth) || 0) -
          (parseFloat(cs.borderRightWidth) || 0)
        )
      }
      const RUN = /[\p{L}\p{N}]{2,}/gu
      for (const { n, host } of allTexts()) {
        if (!host.closest(TOKEN)) continue
        const text = n.textContent ?? ''
        for (const m of text.matchAll(RUN)) {
          const r = document.createRange()
          r.setStart(n, m.index!)
          r.setEnd(n, m.index! + m[0].length)
          const boxes = Array.from(r.getClientRects()).filter((b) => b.width > 0.5)
          if (new Set(boxes.map((b) => Math.round(b.top))).size < 2) continue
          const wide = boxes.reduce((s, b) => s + b.width, 0)
          if (wide > lineWidth(host) - 1) continue
          out.brokenTokens.push(`"${short(m[0], 30)}" in "${short(text, 50)}"`)
        }
      }

      // ---- ungroupedNumber -------------------------------------------------
      const NUM_OK = `${RAW_OK},time,[data-column-kind="id"],[translate="no"]`
      const UNGROUPED = /^[-+−(]?\d{5,}(\.\d+)?(%|[A-Za-z]{1,3})?[),.;:]?$/
      for (const { n, host } of allTexts()) {
        if (host.closest(NUM_OK)) continue
        const text = n.textContent ?? ''
        if (!/\d{5}/.test(text)) continue
        const word = text.split(/\s+/).find((w) => UNGROUPED.test(w))
        if (word) out.ungroupedNumber.push(`"${word}" in "${short(text, 50)}"`)
      }

      for (const k of Object.keys(out) as (keyof TextClassBreaks)[]) out[k] = [...new Set(out[k])]
      return out
    },
    { scope, keys: lowerCaseCatalogKeys(), minPx: MIN_TEXT_PX }
  )
}

/** The size detectors (oversizeText, mixedSizes) live in ./text-size. */
export { findTextSizes, type TextSizeBreaks } from './text-size'
