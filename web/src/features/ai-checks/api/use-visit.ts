import { useEffect } from 'react'

import { post } from '@/lib/api/client'
import type { AICheck } from '../types'
import { aiCheckUrl } from './use-ai-checks'

const HOUR = 3_600_000

/** True when this check may be reported again; remembers it, also over a reload. */
function due(id: string): boolean {
  const key = `ai-check-visit:${id}`
  try {
    const last = Number(sessionStorage.getItem(key))
    const since = Date.now() - last
    if (last && since >= 0 && since < HOUR) return false
    sessionStorage.setItem(key, String(Date.now()))
  } catch {
    // Storage is blocked: one report too many does no harm.
  }
  return true
}

/** A page that reloaded by itself is on the screen, but nobody need be there. */
function openedByPerson(): boolean {
  const nav = performance.getEntriesByType?.('navigation')[0] as
    PerformanceNavigationTiming | undefined
  return nav?.type !== 'reload' || (navigator.userActivation?.hasBeenActive ?? false)
}

/**
 * Tells the server that a person has the page of a check open: when they open
 * it and when they click or press a key there, at most once an hour. A check
 * nobody opens for days stands still, so nothing that runs by itself (reading
 * again, a reload, a tab in the background) may count.
 */
export function useVisit(check: AICheck | undefined, _onTold?: () => void) {
  const id = check && check.state !== 'done' && check.state !== 'stopped' ? check.id : undefined
  useEffect(() => {
    if (!id) return
    const tell = () => {
      if (document.visibilityState !== 'visible' || !due(id)) return
      post(aiCheckUrl(id, 'visits')).catch(() => {
        // Nothing the person could do about it; the next hour tries again.
      })
    }
    const onKey = (e: KeyboardEvent) => {
      if (!e.repeat) tell()
    }
    if (openedByPerson()) tell()
    window.addEventListener('pointerdown', tell)
    window.addEventListener('keydown', onKey)
    return () => {
      window.removeEventListener('pointerdown', tell)
      window.removeEventListener('keydown', onKey)
    }
  }, [id])
}
