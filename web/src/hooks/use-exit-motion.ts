'use client'

import { useEffect, useState, type RefObject } from 'react'

/**
 * Keeps a surface on the page until its closing transition has ended: true
 * while it is open or on its way out. Opened again on the way, it stays the same
 * element, so the transition turns round from where it is. Without a transition
 * it is gone at once.
 */
export function useExitMotion(open: boolean, ref: RefObject<HTMLElement | null>): boolean {
  const [shown, setShown] = useState(open)
  // Derived state, set during render, so opening costs no extra frame.
  if (open && !shown) setShown(true)

  useEffect(() => {
    if (open || !shown) return
    let current = true
    const motions = ref.current?.getAnimations?.() ?? []
    void Promise.allSettled(motions.map((m) => m.finished)).then(() => {
      if (current) setShown(false)
    })
    return () => {
      current = false
    }
  }, [open, shown, ref])

  return open || shown
}
