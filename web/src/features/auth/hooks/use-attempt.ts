'use client'

import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  useTransition,
  type BaseSyntheticEvent,
} from 'react'

/**
 * One attempt of an account form (sign in, register, a new password). While
 * the answer is awaited the fields are read-only, never disabled: a disabled
 * field drops the cursor, and what the person types next is lost.
 *
 * - `sending`: for `readOnly` on the fields, `disabled` on the buttons and
 *   `aria-busy` on the form. It ends with the attempt itself, not with other
 *   requests of the page that are still on their way.
 * - `attempt`: runs one attempt; another one meanwhile is refused. Clear the old
 *   notice before it: a state set inside waits for the answer. An attempt
 *   that opens the next page answers 'leaving': the form stays closed while that
 *   page loads, so a further Enter sends nothing.
 * - `whenIdle`: the form's `onSubmit`. A press during the wait is dropped at
 *   once, so it is not sent after the answer either.
 */
export function useAttempt() {
  const [sending, setSending] = useState(false)
  const [, startTransition] = useTransition()
  // Readable at once: a second Enter comes before the next render.
  const sendingNow = useRef(false)
  const cursor = useRef<HTMLElement | null>(null)

  const attempt = useCallback((run: () => Promise<void | 'leaving'>) => {
    if (sendingNow.current) return
    sendingNow.current = true
    cursor.current = document.activeElement as HTMLElement | null
    setSending(true)
    startTransition(async () => {
      let after: void | 'leaving' = undefined
      try {
        after = await run()
      } finally {
        if (after !== 'leaving') {
          sendingNow.current = false
          setSending(false)
        }
      }
    })
  }, [])

  const whenIdle = useCallback(
    (submit: (event: BaseSyntheticEvent) => unknown) => (event: BaseSyntheticEvent) => {
      if (sendingNow.current) event.preventDefault()
      else void submit(event)
    },
    []
  )

  // The browser's Back may bring the page back as it was left: open again.
  useEffect(() => {
    const reopen = (event: PageTransitionEvent) => {
      if (!event.persisted) return
      sendingNow.current = false
      setSending(false)
    }
    window.addEventListener('pageshow', reopen)
    return () => window.removeEventListener('pageshow', reopen)
  }, [])

  // The button that was pressed is disabled meanwhile, which drops the focus:
  // it goes back there, unless the person has gone elsewhere.
  useLayoutEffect(() => {
    if (sending || !cursor.current) return
    if (document.activeElement === document.body) cursor.current.focus()
    cursor.current = null
  }, [sending])

  return { sending, attempt, whenIdle }
}
