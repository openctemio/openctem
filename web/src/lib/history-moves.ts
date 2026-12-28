/**
 * Hears the browser's Back and Forward before the router does.
 *
 * A browser may tell the listeners of `popstate` in the order they were added,
 * whatever their phase (Chromium does). So the one listener here is added
 * before the app starts (src/instrumentation-client.ts), and a page that has
 * to hold a move asks for it here instead of listening itself.
 */

type Listener = (e: PopStateEvent) => void

const listeners: Listener[] = []
let installed = false

export function installHistoryMoves() {
  if (installed) return
  installed = true
  window.addEventListener('popstate', (e) => listeners.at(-1)?.(e), true)
}

/** Calls `fn` on every Back and Forward, the latest page first and alone. Returns the way out. */
export function onHistoryMove(fn: Listener): () => void {
  installHistoryMoves()
  listeners.push(fn)
  return () => {
    const i = listeners.indexOf(fn)
    if (i >= 0) listeners.splice(i, 1)
  }
}
