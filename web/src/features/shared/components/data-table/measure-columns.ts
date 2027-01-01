/**
 * Measures the natural width of each visible column of a DataTable: the
 * widest of its header and its rows on screen, laid out on one line, cell
 * padding included. Feeds `allocateColumnWidths` (column-sizing.ts).
 *
 * One pass, no layout thrash: all reads of computed styles first, then one
 * hidden measuring box is written with a copy of every cell's content (one
 * stack per column, `width: max-content`, so the stack is as wide as its
 * widest cell), then one read per column, then the box is removed. Cost is
 * O(columns x rendered rows) node copies and one layout, before paint.
 */

/** Natural widths keyed by column id; empty when nothing could be measured (no layout, e.g. jsdom). */
export interface ColumnMeasurement {
  widths: Map<string, number>
  /** At least one data row was measured (not only headers). */
  rows: boolean
  /**
   * Columns with a body cell that cannot end in an ellipsis where its text
   * sits (a chip, a time in an inline-flex row, a count beside marks): below
   * its content such a cell is cut bare, so the column keeps its content
   * width (column-sizing.ts `whole`).
   */
  uncut: Set<string>
}

/**
 * Px added to each measured width: the copy and the live cell can differ by
 * a few px (subpixel text, font hinting), and a value 2 px short of its text
 * ends in an ellipsis for nothing.
 */
export const MEASURE_SLACK = 4

/** Classes whose effect would hide the content's real width in the copy. */
const DROP_CLASS = /(^|:)\[?contain|(^|:)sticky$|truncate$|line-clamp|^max-w-|^w-/

/**
 * Whether every text of a body cell can end in an ellipsis (or a line
 * clamp) where it sits: the first box around the text that is not inline
 * must clip with an ellipsis. Text in a flex item, an inline-flex chip or an
 * inline-block without one is cut bare when its column gets narrower than
 * it. A cell with no text (an icon) has nothing to cut and keeps its width.
 * A row that folds (useFitCount: chips into "+N", run marks) gives way.
 * `title`: a row's title cell (a name and its marks) gives way when its
 * name can end in an ellipsis, whatever marks sit beside it, or when it has
 * no text at all (a blank name).
 */
export function cellCuts(cell: HTMLElement, title = false): boolean {
  // A row that folds its items into "+N" (useFitCount) gives way by folding.
  if (cell.querySelector('[data-fit-key]')) return true
  const tw = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT)
  let any = false
  let some = false
  for (let n = tw.nextNode(); n; n = tw.nextNode()) {
    let box = n.parentElement
    if (!box || !(n.textContent ?? '').trim() || box.closest('.sr-only')) continue
    any = true
    if (box.closest(CHIP_TEXT)) {
      if (!title) return false
      continue
    }
    while (box && box !== cell && /^(inline|contents)$/.test(getComputedStyle(box).display))
      box = box.parentElement
    if (!box) return false
    const cs = getComputedStyle(box)
    const ellipsis =
      cs.textOverflow === 'ellipsis' &&
      /hidden|clip/.test(cs.overflowX || cs.overflow) &&
      !/flex|grid/.test(cs.display)
    // A clamp ends in its ellipsis only where its text wraps.
    const clamp = /\d/.test(cs.webkitLineClamp ?? '') && !/^(nowrap|pre)$/.test(cs.whiteSpace)
    const cuts = ellipsis || clamp
    if (cuts) some = true
    else if (!title) return false
  }
  // A blank title (a row with no name) has nothing to hold whole: it never
  // keeps the whole title column at its widest name.
  return title ? some || !any : any
}

/** Block-level boxes by tag or class: their copy keeps its own display. */
const BLOCK_BOX = /(^|\s)(block|flex|grid|inline-block|inline-flex|inline-grid|table)(\s|$)/
const BLOCK_TAGS = new Set(['DIV', 'P', 'LI', 'UL', 'OL', 'SECTION', 'HEADER', 'FOOTER'])

/**
 * The display of a truncating box's copy: an inline one becomes an
 * inline-block (its whole text on one line), anything already a box keeps
 * its display (stacked lines stay stacked, a flex row stays a row).
 */
export function copyDisplay(el: HTMLElement): string {
  if (!el.classList.contains('truncate')) return el.style.display
  if (BLOCK_TAGS.has(el.tagName) || BLOCK_BOX.test(el.className)) return el.style.display
  return 'inline-block'
}

/**
 * A status chip's label (a lozenge, a badge) is never what gives way in the
 * column's sizing: its column keeps the chip whole (ui-style-contract "A
 * chip is never cut by an ellipsis"); the chip ends in its own ellipsis only
 * when the frame has no room left at all.
 */
// i18n-ok: a CSS selector
const CHIP_TEXT = '[data-slot=status-lozenge], [data-slot=badge]'

function padding(cs: CSSStyleDeclaration): number {
  return (parseFloat(cs.paddingInlineStart) || 0) + (parseFloat(cs.paddingInlineEnd) || 0)
}

/**
 * `root`: the table's frame (holds the `<table>`). `ids`: the visible column
 * ids to measure (others are skipped, e.g. the fixed checkbox column).
 */
export function measureColumns(
  root: HTMLElement,
  ids: readonly string[],
  titles: ReadonlySet<string> = new Set()
): ColumnMeasurement {
  const empty: ColumnMeasurement = { widths: new Map(), rows: false, uncut: new Set() }
  const table = root.querySelector('table')
  if (!table) return empty
  const want = new Set(ids)
  const byColumn = new Map<string, HTMLElement[]>()
  const push = (el: HTMLElement) => {
    const id = el.dataset.columnId
    if (!id || !want.has(id)) return
    const list = byColumn.get(id)
    if (list) list.push(el)
    else byColumn.set(id, [el])
  }
  table.querySelectorAll<HTMLElement>('thead th[data-column-id]').forEach(push)
  const rows = table.querySelectorAll<HTMLElement>('tbody tr[data-row-id]')
  rows.forEach((tr) =>
    tr.querySelectorAll<HTMLElement>(':scope > td[data-column-id]').forEach(push)
  )
  if (byColumn.size === 0) return empty

  // Reads: font and padding per column, once from the header and once from
  // the first body cell (the header has its own type role).
  // The font as longhands: the `font` shorthand reads as "" when a longhand
  // it cannot express is set (font-feature-settings, a numeric variant), and
  // the copy then took the page's font, 20 % wider than the table's
  // (layout-matrix diagnostics 2026-11-30: an 86 px date measured 107 px).
  const sample = (el: HTMLElement) => {
    const cs = getComputedStyle(el)
    return {
      font: {
        fontFamily: cs.fontFamily,
        fontSize: cs.fontSize,
        fontWeight: cs.fontWeight,
        fontStyle: cs.fontStyle,
        fontStretch: cs.fontStretch,
        fontVariantNumeric: cs.fontVariantNumeric,
        fontFeatureSettings: cs.fontFeatureSettings,
        letterSpacing: cs.letterSpacing,
      },
      pad: padding(cs),
    }
  }
  const firstOf = new Map<
    string,
    { head?: ReturnType<typeof sample>; body?: ReturnType<typeof sample> }
  >()
  for (const [id, cells] of byColumn) {
    const head = cells.find((c) => c.tagName === 'TH')
    const body = cells.find((c) => c.tagName === 'TD')
    firstOf.set(id, { head: head && sample(head), body: body && sample(body) })
  }

  // Reads: which columns hold a cell that cannot end in an ellipsis.
  const uncut = new Set<string>()
  for (const [id, cells] of byColumn) {
    if (cells.some((c) => c.tagName === 'TD' && !cellCuts(c, titles.has(id)))) uncut.add(id)
  }

  // Writes: one hidden box, one stack per column.
  const box = document.createElement('div')
  box.setAttribute('aria-hidden', 'true')
  box.setAttribute('data-measure-columns', '')
  box.style.cssText =
    'position:absolute;inset-inline-start:0;top:0;width:0;height:0;overflow:hidden;visibility:hidden;pointer-events:none;contain:layout style size'
  const stacks = new Map<string, HTMLElement>()
  for (const [id, cells] of byColumn) {
    const stack = document.createElement('div')
    stack.style.cssText = 'position:absolute;top:0;width:max-content;white-space:nowrap'
    const first = firstOf.get(id)!
    for (const cell of cells) {
      const s = (cell.tagName === 'TH' ? first.head : first.body) ?? first.body ?? first.head
      if (!s) continue
      const line = document.createElement('div')
      line.style.cssText = 'display:flow-root;width:max-content'
      Object.assign(line.style, s.font)
      line.className = cell.className
        .split(/\s+/)
        .filter((c) => c && !DROP_CLASS.test(c))
        .join(' ')
      // Keep the cell's text rules but drop its box: the copy is laid out at
      // its content's own width, padding added below.
      line.style.padding = '0'
      line.style.overflow = 'visible'
      line.style.maxWidth = 'none'
      line.style.minWidth = '0'
      line.style.position = 'static'
      for (const child of Array.from(cell.childNodes)) line.appendChild(child.cloneNode(true))
      // Copies of truncating boxes show their whole text.
      line.querySelectorAll<HTMLElement>('*').forEach((el) => {
        el.removeAttribute('id')
        // A size container (`@container`) or `contain` has no content width
        // of its own: lift both so the copy shows how wide the value is.
        el.style.containerType = 'normal'
        el.style.contain = 'none'
        if (el.style.maxWidth) el.style.maxWidth = 'none'
        // A box given no width of its own (`w-0 min-w-full`, filled to its
        // cell) is as wide as what it holds.
        if (el.classList.contains('w-0')) {
          el.style.width = 'max-content'
          el.style.minWidth = '0'
        }
        // A row that folds its items into "+N" (useFitCount) is as wide as
        // all of them, not as the folded row it shows.
        const all = Number(el.dataset.fitNatural)
        if (all > 0) {
          el.style.width = `${all}px`
          el.style.flex = 'none'
        }
      })
      line
        .querySelectorAll<HTMLElement>('.truncate, [class*="line-clamp"], [class*="max-w-"]')
        .forEach((el) => {
          el.style.maxWidth = 'none'
          el.style.overflow = 'visible'
          // An inline truncating box (a `<span class="truncate">`) shows its
          // whole text as an inline-block. A block one stays a block: two
          // stacked lines (a name over its source, "3 tasks" over "1
          // overdue") laid side by side measured as their sum, and the
          // column took room another one then lacked.
          el.style.display = copyDisplay(el)
          el.style.webkitLineClamp = 'unset'
        })
      stack.appendChild(line)
    }
    stacks.set(id, stack)
    box.appendChild(stack)
  }
  root.appendChild(box)

  // Reads: one per column (one layout for all of them).
  const widths = new Map<string, number>()
  let any = false
  for (const [id, stack] of stacks) {
    const first = firstOf.get(id)!
    const pad = Math.max(first.body?.pad ?? 0, first.head?.pad ?? 0)
    const w = stack.getBoundingClientRect().width
    if (w > 0) any = true
    widths.set(id, Math.ceil(w + pad + MEASURE_SLACK))
  }
  box.remove()
  if (!any) return empty
  return { widths, rows: rows.length > 0, uncut }
}

/**
 * The room the row's controls take as drawn (px, cell padding included), per
 * column of buttons. Read from the live cells: a button the copy in
 * `measureColumns` missed (drawn later by its own cell, or measured while
 * hidden) must still have its room, or it hangs past the table's edge.
 */
export function drawnControlsWidths(root: HTMLElement): Map<string, number> {
  const out = new Map<string, number>()
  const cells = root.querySelectorAll<HTMLElement>(
    'tbody td[data-column-kind="actions"], tbody td[data-column-kind="decisions"]'
  )
  cells.forEach((td) => {
    const id = td.dataset.columnId
    if (!id) return
    const content = Array.from(td.querySelectorAll<HTMLElement>('button, a')).reduce(
      (sum, el) => sum + el.offsetWidth,
      0
    )
    if (content <= 0) return
    const need = Math.ceil(content + padding(getComputedStyle(td)))
    if (need > (out.get(id) ?? 0)) out.set(id, need)
  })
  return out
}
