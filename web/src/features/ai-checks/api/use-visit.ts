import { useEffect, useEffectEvent } from 'react'

import { post } from '@/lib/api/client'
import type { AICheck } from '../types'
import { aiCheckUrl } from './use-ai-checks'

const HOUR = 3_600_000

/** True when this check may be reported again; remembers it, also over a reload. */
function due(id: string, always: boolean): boolean {
  const key = `ai-check-visit:${id}`
  try {
    const last = Number(sessionStorage.getItem(key))
    const since = Date.now() - last
    if (!always && last && since >= 0 && since < HOUR) return false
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
 *
 * Before the start every opening is told: when the AI settings changed, the
 * server then makes the estimate again. `onTold` reads the check again.
 */
export function useVisit(check: AICheck | undefined, onTold?: () => void) {
  const id = check && check.state !== 'done' && check.state !== 'stopped' ? check.id : undefined
  const told = useEffectEvent(() => onTold?.())
  const notStarted = useEffectEvent(() => check?.state === 'ready')
  useEffect(() => {
    if (!id) return
    const report = (always: boolean) => {
      if (document.visibilityState !== 'visible' || !due(id, always)) return
      post(aiCheckUrl(id, 'visits')).then(told, () => {
        // Nothing the person could do about it; the next hour tries again.
      })
    }
    const tell = () => report(false)
    const onKey = (e: KeyboardEvent) => {
      if (!e.repeat) tell()
    }
    if (openedByPerson()) report(notStarted())
    window.addEventListener('pointerdown', tell)
    window.addEventListener('keydown', onKey)
    return () => {
      window.removeEventListener('pointerdown', tell)
      window.removeEventListener('keydown', onKey)
    }
  }, [id])
}
