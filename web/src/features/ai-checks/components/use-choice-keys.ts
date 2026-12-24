import { useEffect, useRef } from 'react'

import { TRIAGE_IGNORE_SELECTOR } from '@/features/findings/lib/triage-keys'

/**
 * One key per choice while nothing else wants the keyboard: not while the
 * person types, nor with a dialog open, nor for a held key.
 */
export function useChoiceKeys(keys: Record<string, () => void>, enabled = true) {
  const latest = useRef(keys)
  useEffect(() => {
    latest.current = keys
  })
  useEffect(() => {
    if (!enabled) return
    const onKey = (e: KeyboardEvent) => {
      if (e.repeat || e.defaultPrevented || e.metaKey || e.ctrlKey || e.altKey) return
      const target = e.target instanceof Element ? e.target : null
      const button = target?.closest('button')
      // A digit does not press a button, so the choices still work after a click.
      if (target?.closest(TRIAGE_IGNORE_SELECTOR) && !(button && /^[0-9]$/.test(e.key))) return
      if (document.querySelector('[role="dialog"], [role="alertdialog"]')) return
      if (!Object.hasOwn(latest.current, e.key)) return
      e.preventDefault()
      latest.current[e.key]()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [enabled])
}
