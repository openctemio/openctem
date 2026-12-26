import { useCallback, useMemo, useState, type FocusEvent } from 'react'

/**
 * When a form says what is missing: at a field once the person left it, at
 * every field once they pressed Save, never on a form nobody has touched. The
 * caller knows whether something is missing; this knows whether to say so.
 */
export function useShownErrors() {
  const [left, setLeft] = useState<readonly string[]>([])
  const [all, setAll] = useState(false)
  const showAll = useCallback(() => setAll(true), [])
  const reset = useCallback(() => {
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
          setLeft((was) => (was.includes(field) ? was : [...was, field]))
        },
      }),
      showAll,
      reset,
    }),
    [all, left, showAll, reset]
  )
}
