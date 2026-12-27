'use client'

import { useEffect, useState } from 'react'
import { usePathname } from 'next/navigation'

/** Small moves of a finger are not a direction. */
const STEP = 8

/**
 * Whether the button steps aside: while the page is read downwards, so that
 * every control under the button can be reached. It is back when the page goes
 * up, at its end (which keeps room for the button) and on another page.
 */
export function useSteppedAside(active: boolean): boolean {
  const pathname = usePathname()
  const [asideOn, setAsideOn] = useState<string | null>(null)
  useEffect(() => {
    if (!active) return
    const tops = new WeakMap<Element, number>()
    const scrolled = (e: Event) => {
      const el = e.target instanceof Element ? e.target : document.scrollingElement
      // The page itself, not a small list in it or anything that lies above it.
      if (!el || el.clientHeight < window.innerHeight / 2) return
      if (el.closest('[role="dialog"], [data-slot="assistant-window"]')) return
      const top = el.scrollTop
      const moved = top - (tops.get(el) ?? 0)
      const atEnd = top + el.clientHeight >= el.scrollHeight - STEP
      if (Math.abs(moved) < STEP && !atEnd && top > STEP) return
      tops.set(el, top)
      setAsideOn(moved > 0 && !atEnd && top > STEP ? pathname : null)
    }
    // Capture: the page may scroll inside its own container.
    window.addEventListener('scroll', scrolled, { capture: true, passive: true })
    return () => window.removeEventListener('scroll', scrolled, { capture: true })
  }, [active, pathname])
  return active && asideOn === pathname
}
