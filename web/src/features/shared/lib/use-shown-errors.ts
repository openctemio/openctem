import { useCallback, useEffect, useMemo, useRef, useState, type FocusEvent } from 'react'

/**
 * When a form says what is missing: at a field once the person left it, at
 * every field once they pressed Save, never on a form nobody has touched. The
 * caller knows whether something is missing; this knows whether to say so.
 *
 * A press that takes the person out of a field waits: the red line moves what is
 * below it, and a button that moves away under the pointer is not pressed. The
 * line shows once the pointer is released and the click has arrived.
 */
export function useShownErrors() {
  const [left, setLeft] = useState<readonly string[]>([])
  const [all, setAll] = useState(false)
  const pressed = useRef(false)
  const waiting = useRef<string[]>([])
  const leave = useCallback(
    (fields: readonly string[]) => setLeft((was) => [...new Set([...was, ...fields])]),
    []
  )
  useEffect(() => {
    let later: ReturnType<typeof setTimeout> | undefined
    const down = () => {
      pressed.current = true
      clearTimeout(later)
    }
    // A finger focuses only after it is lifted, with the mouse events that follow.
    const up = () => {
      pressed.current = false
      clearTimeout(later)
      // The click comes right after the release.
      later = setTimeout(() => {
        if (waiting.current.length) leave(waiting.current.splice(0))
      })
    }
    const starts = ['pointerdown', 'mousedown'] as const
    const ends = ['pointerup', 'pointercancel', 'mouseup'] as const
    for (const e of starts) document.addEventListener(e, down, true)
    for (const e of ends) document.addEventListener(e, up, true)
    return () => {
      clearTimeout(later)
      for (const e of starts) document.removeEventListener(e, down, true)
      for (const e of ends) document.removeEventListener(e, up, true)
    }
  }, [leave])
  const showAll = useCallback(() => setAll(true), [])
  const reset = useCallback(() => {
    waiting.current = []
    setLeft([])
    setAll(false)
  }, [])
  return useMemo(
    () => ({
      shown: (field: string) => all || left.includes(field),
      /** Spread on the element around a field, its buttons included. */
      watch: (field: string) => ({
        onBlur: (e: FocusEvent<HTMLElement>) => {
          const to = e.relatedTarget
          if (e.currentTarget.contains(to) || to?.closest('[role="listbox"]')) return
          // Another window (to copy a key, say): the field is still the one in use.
          if (document.activeElement === e.target) return
          if (pressed.current) waiting.current.push(field)
          else leave([field])
        },
      }),
      showAll,
      reset,
    }),
    [all, left, leave, showAll, reset]
  )
}
