'use client'

import * as React from 'react'

/**
 * The short "copied" mark of a copy button.
 *
 * `markCopied()` turns it on for `resetAfterMs`; copying again starts the time
 * again. Pass a key when one component has several copy buttons. The timer is
 * cleared on unmount, and a copy that finishes after unmount starts none: a
 * timer left behind fails a test run once its window is gone.
 */
export function useCopied(resetAfterMs: number) {
  const [copiedKey, setKey] = React.useState<string | null>(null)
  const timer = React.useRef<ReturnType<typeof setTimeout> | undefined>(undefined)
  const mounted = React.useRef(true)

  React.useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
      clearTimeout(timer.current)
    }
  }, [])

  const markCopied = React.useCallback(
    (key: string = '') => {
      if (!mounted.current) return
      clearTimeout(timer.current)
      setKey(key)
      timer.current = setTimeout(() => setKey(null), resetAfterMs)
    },
    [resetAfterMs]
  )

  return { copied: copiedKey !== null, copiedKey, markCopied }
}
