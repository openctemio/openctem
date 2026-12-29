'use client'

import * as React from 'react'

import { onHistoryMove } from '@/lib/history-moves'
import { validateRedirectUrl } from '@/lib/redirect'
import { holdUnsaved } from '@/lib/unsaved-input'

/** The part of the Navigation API used here (TypeScript's DOM types may lack it). */
interface HistoryPlace {
  index: number
  url: string | null
}
interface NavigationLike extends EventTarget {
  currentEntry: HistoryPlace | null
}

/** Asks the page with unsaved changes about a move to this in-app address. */
type Ask = (url: URL) => boolean

/** The pages asking now; the last one is the one on screen. */
const asking: Ask[] = []

/**
 * For a move the code makes itself (the command palette, a shortcut) instead
 * of a link: true when the page on screen has unsaved changes and now asks, so
 * the caller must not go there.
 */
export function heldByUnsavedChanges(href: string): boolean {
  const ask = asking.at(-1)
  return ask ? ask(new URL(href, window.location.href)) : false
}

/**
 * Warns before leaving a page with unsaved changes.
 *
 * - Closing or reloading the tab: the browser's own beforeunload prompt.
 * - In-app links: a click on a same-origin link is held and `onBlocked`
 *   receives its URL, so the page can ask and then navigate.
 * - The browser's Back and Forward: the address is put back first, then
 *   `onBlocked` receives the one that was asked for.
 * - Moves in code: `heldByUnsavedChanges`.
 *
 * Links opened in a new tab or window, downloads and hash links pass.
 */
export function useUnsavedChangesGuard(dirty: boolean, onBlocked: (href: string) => void) {
  const onBlockedRef = React.useRef(onBlocked)
  React.useEffect(() => {
    onBlockedRef.current = onBlocked
  }, [onBlocked])

  React.useEffect(() => {
    if (!dirty) return
    // An automatic reload after an upgrade waits too (src/lib/deployment-skew.ts).
    const release = holdUnsaved()
    const beforeUnload = (e: BeforeUnloadEvent) => {
      e.preventDefault()
      // Some browsers still need a return value to show the prompt.
      e.returnValue = ''
    }
    const ask: Ask = (url) => {
      if (url.origin !== window.location.origin) return false
      if (url.pathname === window.location.pathname && url.search === window.location.search)
        return false
      onBlockedRef.current(validateRedirectUrl(url.pathname + url.search + url.hash))
      return true
    }
    const onClick = (e: MouseEvent) => {
      if (e.defaultPrevented || e.button !== 0) return
      if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return
      const a = (e.target as Element | null)?.closest?.('a[href]') as HTMLAnchorElement | null
      if (!a || a.target === '_blank' || a.hasAttribute('download')) return
      if (a.dataset.skipUnsavedGuard !== undefined) return
      if (!ask(new URL(a.href, window.location.href))) return
      e.preventDefault()
      e.stopPropagation()
      // The menu the link sits in never hears the click: close it, as a choice
      // does, so the question is not asked over a menu that stays open.
      if (a.closest('[role="menu"], [data-slot="action-sheet-row"]'))
        a.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))
    }

    // Back and Forward cannot be stopped, only undone: when the browser says
    // it moved, go back to where the person was before the router hears of it
    // (src/lib/history-moves.ts), and ask. The Navigation API tells how far the move went; without it the move
    // is taken for one step back, by far the most common.
    const nav = (window as unknown as { navigation?: NavigationLike }).navigation
    const start = window.location.pathname + window.location.search
    let from: HistoryPlace | null = null
    let returning = false
    let returned: ReturnType<typeof setTimeout> | undefined
    const onEntryChange = (e: Event) => {
      const change = e as Event & { navigationType?: string | null; from?: HistoryPlace }
      from = change.navigationType === 'traverse' && change.from ? change.from : null
    }
    const onPop = (e: PopStateEvent) => {
      if (returning) {
        returning = false
        clearTimeout(returned)
        e.stopImmediatePropagation()
        return
      }
      const was = from?.url ? new URL(from.url).pathname + new URL(from.url).search : start
      const target = new URL(window.location.href)
      if (target.pathname + target.search === was) return
      const steps = from && nav?.currentEntry ? from.index - nav.currentEntry.index : 1
      if (steps === 0) return
      e.stopImmediatePropagation()
      returning = true
      // Never swallow a later move when the way back did not happen.
      returned = setTimeout(() => (returning = false), 1000)
      window.history.go(steps)
      onBlockedRef.current(validateRedirectUrl(target.pathname + target.search + target.hash))
    }

    asking.push(ask)
    window.addEventListener('beforeunload', beforeUnload)
    document.addEventListener('click', onClick, true)
    const stopHearing = onHistoryMove(onPop)
    nav?.addEventListener('currententrychange', onEntryChange)
    return () => {
      release()
      clearTimeout(returned)
      asking.splice(asking.indexOf(ask), 1)
      window.removeEventListener('beforeunload', beforeUnload)
      document.removeEventListener('click', onClick, true)
      stopHearing()
      nav?.removeEventListener('currententrychange', onEntryChange)
    }
  }, [dirty])
}
