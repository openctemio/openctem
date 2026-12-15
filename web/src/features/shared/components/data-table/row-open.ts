import type * as React from 'react'

/**
 * Keyboard for a list row or phone card that opens a detail on click
 * (web/docs/ui-style-contract.md, "Keyboard and screen readers"). Used by the
 * shared DataTable (its rows and automatic phone cards) and by the shared
 * phone cards that open on a tap.
 */

/**
 * A desktop row that opens on click, focused from the keyboard: the focus
 * ring drawn inside its cells (a table row paints no outline of its own, and
 * pinned cells would cover one): top and bottom on every cell, the sides on
 * the first and last.
 */
export const ROW_FOCUS_CLASS =
  'outline-none focus-visible:[&>td]:shadow-[inset_0_2px_0_var(--ring),inset_0_-2px_0_var(--ring)] focus-visible:[&>td:first-child]:shadow-[inset_2px_0_0_var(--ring),inset_0_2px_0_var(--ring),inset_0_-2px_0_var(--ring)] focus-visible:[&>td:last-child]:shadow-[inset_-2px_0_0_var(--ring),inset_0_2px_0_var(--ring),inset_0_-2px_0_var(--ring)]' // design-ok: the ring token as a row focus ring, drawn on the cells

/** A card that opens on a tap, focused from the keyboard. */
export const CARD_FOCUS_CLASS =
  'outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset'

/**
 * A row's own keyboard way to its detail: the name link (`RowNameLink`
 * marks itself with `data-row-open`). A row that holds one is not a tab stop
 * as well; the link is the control, and one stop per row is enough.
 */
export const ROW_OPEN_SELECTOR = '[data-row-open]'

/**
 * Whether a row or card that opens on click is a tab stop: yes unless it
 * holds its own link to the detail. Called from a ref, after the row's
 * content is in the document, and again on every render.
 */
export function rowTabStop(el: HTMLElement | null, opens: boolean) {
  if (el) el.tabIndex = opens && !el.querySelector(ROW_OPEN_SELECTOR) ? 0 : -1
}

/**
 * Enter or Space on a focused row (or card) opens it, as a click does. Keys
 * pressed on a control inside the row (its checkbox, menu, a link, a field)
 * stay with that control.
 */
export function onRowOpenKey(e: React.KeyboardEvent<HTMLElement>, open: () => void) {
  if (e.target !== e.currentTarget || e.defaultPrevented) return
  if (e.key !== 'Enter' && e.key !== ' ') return
  if (e.ctrlKey || e.metaKey || e.altKey) return
  e.preventDefault()
  open()
}
