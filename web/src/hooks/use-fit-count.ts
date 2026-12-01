'use client'

import * as React from 'react'
import { foldToFit } from '@/lib/fit-row'

/**
 * How many items of a one-line row fit in the row, measured. The row is
 * `rowRef`; every item rendered in it carries `data-fit-key` with its key.
 * Each item's width is cached by key the first time it is on screen (so all
 * items show once, then the row folds), and the row re-folds when it is
 * resized. Where nothing can be measured (jsdom, a hidden row) every item
 * shows. The fold rule is `foldToFit`: whole items in order, the rest in
 * "+N". The row carries `data-fit-natural`, the width it needs to show every
 * item, so a content-sized table column is as wide as the whole row.
 */
export function useFitCount<T extends HTMLElement>(
  keys: readonly string[],
  {
    gap,
    more,
    alwaysMore = false,
    reserve = 0,
    minFirst = 0,
  }: {
    gap: number
    more: number
    alwaysMore?: boolean
    /** Room always kept at the row's end for a control after the items (px, its gap included). */
    reserve?: number | (() => number)
    /**
     * The first item can end in an ellipsis: it stays, cut, while this many
     * px of it fit beside "+N" (`foldToFit`). Its wrapper must then shrink.
     */
    minFirst?: number
  }
): { rowRef: React.RefObject<T | null>; fit: number } {
  const rowRef = React.useRef<T>(null)
  const widths = React.useRef(new Map<string, number>())
  // The row width the last fold was computed for.
  const foldedAt = React.useRef(-1)
  const [fit, setFit] = React.useState(keys.length)
  const [tick, setTick] = React.useState(0)
  // A new array with the same keys (every render) is the same list: the fold
  // re-runs only when the keys themselves change.
  const signature = keys.join('\u0000')
  const list = React.useMemo(() => (signature ? signature.split('\u0000') : []), [signature])

  React.useEffect(() => {
    const row = rowRef.current
    if (!row || typeof ResizeObserver === 'undefined') return
    const ro = new ResizeObserver(() => {
      // Only a change of the row's own width can change the fold. Compared
      // with the width the last fold used, not the width when this observer
      // started: a table cell that got its column width between the fold and
      // this effect (a content-sized column measured after the first paint)
      // left the row folded to "+N" with the room beside it empty.
      if (row.clientWidth === foldedAt.current) return
      setTick((n) => n + 1)
    })
    ro.observe(row)
    // Widths measured in a fallback font are wrong once the web font loads.
    let live = true
    document.fonts?.ready.then(() => {
      if (!live) return
      widths.current.clear()
      setTick((n) => n + 1)
    })
    return () => {
      live = false
      ro.disconnect()
    }
  }, [])

  React.useLayoutEffect(() => {
    const row = rowRef.current
    if (!row) return
    row.querySelectorAll<HTMLElement>('[data-fit-key]').forEach((el) => {
      const key = el.dataset.fitKey
      const w = el.offsetWidth
      // A first item shown cut (`minFirst`) is narrower than itself: keep
      // the widest width seen (the cache is cleared when the fonts load).
      if (key && w > (widths.current.get(key) ?? 0)) widths.current.set(key, w)
    })
    // A function reads the room from the page as it is laid out (a figure
    // after the items, measured in the same pass): no first pass without it.
    const kept = typeof reserve === 'function' ? reserve() : reserve
    const total = row.clientWidth
    foldedAt.current = total
    const unmeasured = list.some((k) => !widths.current.has(k))
    const next =
      total === 0 || unmeasured
        ? list.length
        : foldToFit(
            Math.max(0, total - kept),
            list.map((k) => widths.current.get(k) ?? 0),
            gap,
            more,
            alwaysMore,
            minFirst
          )
    // The row's whole width (every item, then "+N" when some always fold),
    // for a content-sized table: its column asks for this width, not for the
    // folded row it holds (measure-columns.ts reads `data-fit-natural`).
    if (!unmeasured && list.length > 0) {
      const all =
        list.reduce((s, k) => s + (widths.current.get(k) ?? 0), 0) +
        gap * Math.max(0, list.length - 1) +
        (alwaysMore ? gap + more : 0) +
        kept
      row.dataset.fitNatural = String(Math.ceil(all))
    } else delete row.dataset.fitNatural
    if (next !== fit) setFit(next)
    // The fold settles: it only reads cached widths and the row's own width,
    // which folding does not change.
  }, [list, tick, fit, gap, more, alwaysMore, reserve, minFirst])

  return { rowRef, fit: Math.min(fit, keys.length) }
}
