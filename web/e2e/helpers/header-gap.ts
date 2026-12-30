import type { Page } from '@playwright/test'

/**
 * Header targets that touch. A table header row draws one target per column
 * (the shared sort button, or a link or button a header holds); two
 * neighbouring targets that overlap or meet read as one control, and a click
 * on the seam lands on the wrong column. The shared header keeps them at
 * least 4 px apart (its bleed is smaller than the cell's padding); before
 * that a header at its cell's edge reached 2 px into the next cell and the
 * next one reached back, and the general overlap checks, which count an
 * overlap only past 2 px and only between drawn boxes, never saw it.
 *
 *   headerGap  in one header row (`thead tr`, or a `role=row` of
 *              `role=columnheader` cells), two targets of different header
 *              cells that sit side by side on one line (they share more than
 *              2 px of height) with less than HEADER_MIN_GAP px between the
 *              end of one and the start of the next, or overlapping. A
 *              target is the cell's sort button (`data-slot=sort-button`),
 *              else its first visible button, link, check box or field.
 *              Measured on the drawn boxes, in the order they stand on
 *              screen, so it holds for right-to-left too. A line reads
 *              `header targets "<a>" and "<b>" overlap by N px` or
 *              `header targets "<a>" and "<b>" N px apart (2 needed)`
 */

export type HeaderGapBreaks = { headerGap: string[] }

/** The least room between two neighbouring header targets, in CSS px. */
export const HEADER_MIN_GAP = 2

export async function findHeaderGaps(
  page: Page,
  { scope = 'main' }: { scope?: string } = {}
): Promise<HeaderGapBreaks> {
  return page.evaluate(
    ({ scope, minGap }) => {
      const out: HeaderGapBreaks = { headerGap: [] }
      const short = (s: string | null | undefined, n = 30) =>
        (s ?? '').replace(/\s+/g, ' ').trim().slice(0, n)
      const unseen = (el: Element): boolean => {
        for (let a: Element | null = el; a; a = a.parentElement) {
          const cs = getComputedStyle(a)
          if (cs.display === 'none' || cs.visibility === 'hidden' || cs.opacity === '0') return true
          if (a.closest('[inert]')) return true
        }
        return false
      }
      const TARGET =
        'button, a[href], [role=button], [role=checkbox], input:not([type=hidden]), select'
      const targetOf = (cell: Element): Element | null => {
        const all = [
          ...Array.from(cell.querySelectorAll('[data-slot=sort-button]')),
          ...Array.from(cell.querySelectorAll(TARGET)),
        ]
        for (const t of all) {
          const r = t.getBoundingClientRect()
          if (r.width >= 1 && r.height >= 1 && !unseen(t)) return t
        }
        return null
      }
      const nameOf = (el: Element) =>
        short(el.getAttribute('aria-label') || el.textContent || el.getAttribute('title')) ||
        el.tagName.toLowerCase()
      const rows = new Set<Element>()
      for (const root of Array.from(document.querySelectorAll(scope))) {
        for (const r of Array.from(root.querySelectorAll('thead tr, [role=row]'))) rows.add(r)
        if (root.matches('thead tr, [role=row]')) rows.add(root)
      }
      for (const row of rows) {
        const cells = Array.from(row.children).filter((c) =>
          c.matches('th, td, [role=columnheader]')
        )
        // A body row of a grid has cells, not column headers.
        if (!row.closest('thead') && !cells.some((c) => c.matches('[role=columnheader]'))) continue
        const targets = cells
          .map((cell) => {
            const t = targetOf(cell)
            return t && { cell, t, r: t.getBoundingClientRect() }
          })
          .filter((x): x is { cell: Element; t: Element; r: DOMRect } => !!x)
          .sort((a, b) => a.r.left - b.r.left)
        for (let i = 0; i + 1 < targets.length; i++) {
          const a = targets[i]
          const b = targets[i + 1]
          if (a.cell === b.cell) continue
          const shared = Math.min(a.r.bottom, b.r.bottom) - Math.max(a.r.top, b.r.top)
          if (shared <= 2) continue
          const gap = b.r.left - a.r.right
          if (gap >= minGap) continue
          const px = Math.round(Math.abs(gap) * 10) / 10
          out.headerGap.push(
            gap < 0
              ? `header targets "${nameOf(a.t)}" and "${nameOf(b.t)}" overlap by ${px} px`
              : `header targets "${nameOf(a.t)}" and "${nameOf(b.t)}" ${px} px apart (${minGap} needed)`
          )
        }
      }
      out.headerGap = [...new Set(out.headerGap)]
      return out
    },
    { scope, minGap: HEADER_MIN_GAP }
  )
}
