/**
 * Where keyboard focus goes when a dialog, sheet, alert dialog, popover or
 * menu closes.
 *
 * Radix gives focus back to the element that had it when the surface opened.
 * When the surface was opened from a menu item the menu has gone by then, so
 * focus falls to the start of the page and a keyboard user loses their place.
 * We remember the last button or link the person pressed outside any open
 * surface (the menu's own button, for example) and use it when nothing else
 * holds focus.
 */

const SURFACE =
  '[role="menu"],[role="dialog"],[role="alertdialog"],[role="listbox"],[data-radix-popper-content-wrapper]'
const OPENER = 'button,a[href],[role="button"],[role="tab"],summary,input,select,textarea'

let lastOpener: HTMLElement | null = null
let installed = false

function remember(target: EventTarget | null) {
  if (!(target instanceof Element)) return
  const el = target.closest<HTMLElement>(OPENER)
  if (!el || el.closest(SURFACE)) return
  lastOpener = el
}

function install() {
  if (installed || typeof document === 'undefined') return
  installed = true
  document.addEventListener('pointerdown', (e) => remember(e.target), true)
  document.addEventListener(
    'keydown',
    (e) => {
      if (e.key === 'Enter' || e.key === ' ') remember(e.target)
    },
    true
  )
}

install()

/** Focus is on its way back to the button of a surface that just closed. */
let returning = false

/** Whether focus arrives because a surface closed: a tooltip then stays closed. */
const isFocusReturning = () => returning

/** Gives the focus back to `el` without its tooltip coming up. */
function returnFocusTo(el: HTMLElement | null | undefined) {
  returning = true
  el?.focus({ preventScroll: true })
  returning = false
}

/**
 * Whether the person has already moved on to something else. Focus goes back in
 * a timer after the surface has left, and on a busy page a click is handled
 * before that timer. Taking the focus then would close what the click opened.
 * The leaving surface itself, and something that only holds the element the focus
 * goes back to (a dialog around it), are not "else".
 */
function focusIsElsewhere(leaving: EventTarget | null, back: HTMLElement | null) {
  const active = document.activeElement
  if (!active || active === document.body) return false
  if (leaving instanceof Node && leaving.contains(active)) return false
  return !(back && active.contains(back))
}

/**
 * The `onCloseAutoFocus` of a surface's Content: the caller's handler first;
 * nothing when the focus is already elsewhere; when neither took over and focus
 * is nowhere after Radix is done, back to the last opener if it is still on the
 * page.
 */
function closeAutoFocus(handler?: (event: Event) => void) {
  return (event: Event) => {
    // The handler, or Radix right after it, moves the focus in this same task.
    returning = true
    queueMicrotask(() => {
      returning = false
    })
    handler?.(event)
    if (event.defaultPrevented) return
    if (focusIsElsewhere(event.target, lastOpener)) {
      event.preventDefault()
      return
    }
    const opener = lastOpener
    setTimeout(() => {
      // The page may be gone by now (a closed window, a finished test).
      if (typeof document === 'undefined') return
      const active = document.activeElement
      if ((!active || active === document.body) && opener?.isConnected) {
        returnFocusTo(opener)
      }
    }, 0)
  }
}

/**
 * For an `onCloseAutoFocus` that knows itself where the focus goes: back to `el`,
 * unless the person is on something else by now. A surface can take a while to
 * leave, and what was opened from it may be in use already. Without `el` on the
 * page the surface's default applies.
 */
function giveFocusBack(event: Event, el: HTMLElement | null | undefined) {
  if (!el?.isConnected) return
  event.preventDefault()
  if (!focusIsElsewhere(event.target, el)) returnFocusTo(el)
}

/** Test hook: forget the remembered opener. */
function resetOpenerForTests() {
  lastOpener = null
}

export { closeAutoFocus, giveFocusBack, isFocusReturning, resetOpenerForTests, returnFocusTo }
