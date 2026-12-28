import { useCallback, useEffect, useRef } from 'react'

/** From this length on, counting and drawing on every letter would be felt. */
export const LARGE_TEXT = 20_000
const PAUSE_MS = 150

/**
 * Calls `put` at once for a short text, and for a large one when typing
 * pauses. `key` names the document: a call for another one is dropped.
 */
export function useCalm(put: (text: string) => void, key: string): (text: string) => void {
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined)
  const latest = useRef(put)
  useEffect(() => {
    latest.current = put
  })
  useEffect(() => () => clearTimeout(timer.current), [key])
  return useCallback((text) => {
    clearTimeout(timer.current)
    if (text.length < LARGE_TEXT) latest.current(text)
    else timer.current = setTimeout(() => latest.current(text), PAUSE_MS)
  }, [])
}
