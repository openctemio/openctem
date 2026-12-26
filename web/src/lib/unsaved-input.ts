/**
 * Is there text on this page that nobody saved?
 *
 * Asked before the page reloads by itself (src/lib/deployment-skew.ts). It
 * watches every field instead of asking each form, so a new form is covered
 * without doing anything. When in doubt the answer is yes: a notice too many
 * costs a click, a reload too many costs the text.
 *
 * Values stay in memory, and a password is never copied: only whether its
 * field is empty is read.
 */

type Field = HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement

interface Touched {
  field: Element
  /** The value before the person touched it; undefined when it was not seen. */
  before: string | undefined
  edited: boolean
  /** What the field belongs to: while it is open, a hidden step still counts. */
  scope: Element | null
  path: string
}

const NOT_INPUT = new Set(['search', 'hidden', 'button', 'submit', 'reset', 'image'])

let touched: Touched[] = []
let holds = 0

function fieldOf(target: EventTarget | null): Element | null {
  if (!(target instanceof Element)) return null
  if (target.closest('[role="search"], [role="searchbox"], [cmdk-input]')) return null
  if (target instanceof HTMLInputElement) return NOT_INPUT.has(target.type) ? null : target
  if (target instanceof HTMLTextAreaElement || target instanceof HTMLSelectElement) return target
  return target.closest('[contenteditable="true"]')
}

function valueOf(field: Element): string {
  if (field instanceof HTMLInputElement) {
    if (field.type === 'checkbox' || field.type === 'radio') return String(field.checked)
    if (field.type === 'password') return field.value ? 'typed' : ''
  }
  if (field.matches('input, textarea, select')) return (field as Field).value
  return field.textContent ?? ''
}

function gone(t: Touched): boolean {
  if (t.field.isConnected) return false
  if (t.scope) return !t.scope.isConnected
  return t.path !== window.location.pathname
}

function entryOf(field: Element, before: string | undefined): Touched {
  const known = touched.find((t) => t.field === field)
  if (known) return known
  touched = touched.filter((t) => !gone(t))
  const entry: Touched = {
    field,
    before,
    edited: false,
    scope: field.closest('[role="dialog"], [role="alertdialog"], form'),
    path: window.location.pathname,
  }
  touched.push(entry)
  return entry
}

function onBefore(e: Event) {
  const field = fieldOf(e.target)
  if (field) entryOf(field, valueOf(field))
}

function onEdit(e: Event) {
  const field = fieldOf(e.target)
  if (field) entryOf(field, undefined).edited = true
}

const BEFORE = ['focusin', 'pointerdown', 'beforeinput'] as const
const EDIT = ['input', 'change'] as const

/** Starts watching; returns the function that stops and forgets. */
export function watchUnsavedInput(): () => void {
  if (typeof document === 'undefined') return () => {}
  for (const n of BEFORE) document.addEventListener(n, onBefore, true)
  for (const n of EDIT) document.addEventListener(n, onEdit, true)
  return () => {
    for (const n of BEFORE) document.removeEventListener(n, onBefore, true)
    for (const n of EDIT) document.removeEventListener(n, onEdit, true)
    touched = []
  }
}

/**
 * For a dialog that saves a field and stays open, on success only: `sent`, the
 * text as it went out, is the field's new starting value. Text typed while the
 * request ran differs from it and still counts. A password field is left alone:
 * its value is never kept here, so clear it after the save.
 */
export function markSaved(field: Element | null, sent: string): void {
  if (field instanceof HTMLInputElement && field.type === 'password') return
  const known = touched.find((t) => t.field === field)
  if (known) known.before = sent
}

/** For a form that knows it has changes a field does not show. */
export function holdUnsaved(): () => void {
  let held = true
  holds++
  return () => {
    if (held) holds--
    held = false
  }
}

/**
 * hasUnsavedInputIn is true while a field inside `root` that is on screen holds
 * something other than before the person touched it. Asked before a dialog
 * closes, so a field a script filled does not count: only one that was seen
 * before its edit.
 */
export function hasUnsavedInputIn(root: Element | null): boolean {
  if (!root) return false
  return touched.some(
    (t) =>
      t.edited && t.before !== undefined && root.contains(t.field) && valueOf(t.field) !== t.before
  )
}

/**
 * hasUnsavedInput is true while something typed or chosen is not back to what
 * it was. `onScreenOnly` leaves out fields that are no longer on the page.
 */
export function hasUnsavedInput({ onScreenOnly = false } = {}): boolean {
  if (holds > 0) return true
  return touched.some((t) => {
    if (!t.edited || gone(t)) return false
    if (!t.field.isConnected) return !onScreenOnly
    return t.before === undefined || valueOf(t.field) !== t.before
  })
}
