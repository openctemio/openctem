/**
 * Keeps toasts off a pinned save bar. The app's toaster stands at the bottom
 * right (src/components/app-toaster.tsx), where a settings form pins its Save
 * button: "Saved" would cover the button of the next change. The bar says how
 * much room it takes and the toaster adds it to its distance from the edge.
 */

/** The room taken at the bottom of the window, read by the toaster. */
export const TOAST_INSET_VAR = '--toast-bottom-inset'

const BAR = '[data-slot="settings-save-bar"]'

/** Further up than this, a bar stands clear above the toasts. */
const TOAST_ZONE_PX = 240

/** Measures every save bar on the page and sets, or clears, the room. */
export function syncToastInset(): void {
  const taken = [...document.querySelectorAll(BAR)]
    .map((bar) => window.innerHeight - bar.getBoundingClientRect().top)
    .filter((px) => px > 0 && px < TOAST_ZONE_PX)
  const root = document.documentElement.style
  if (taken.length) root.setProperty(TOAST_INSET_VAR, `${Math.ceil(Math.max(...taken))}px`)
  else root.removeProperty(TOAST_INSET_VAR)
}

/** Follows the bars while one is shown; the returned function stops it. */
export function followSaveBar(): () => void {
  syncToastInset()
  // Capture: the page scrolls inside its own container, not the window.
  window.addEventListener('scroll', syncToastInset, { capture: true, passive: true })
  window.addEventListener('resize', syncToastInset)
  return () => {
    window.removeEventListener('scroll', syncToastInset, { capture: true })
    window.removeEventListener('resize', syncToastInset)
    syncToastInset()
  }
}
