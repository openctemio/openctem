import * as React from 'react'

import { revealCredential } from '../api/use-credentials-api'

/** How long a shown value stays on the screen. */
export const SHOWN_SECONDS = 30

/** Hides the value on the screen, if any: only one is shown at a time. */
let hideShown: (() => void) | null = null

/**
 * One leaked value on the screen. It is asked for one at a time, lives only
 * in this state, and goes away by itself: after 30 seconds, when the window
 * or tab is left, when another value is opened, and with the field. An answer
 * that arrives after the reader left is dropped.
 */
export function useShownSecret(credentialId: string, field?: string) {
  const [value, setValue] = React.useState<string | null>(null)
  const [secondsLeft, setSecondsLeft] = React.useState(0)
  const [isLoading, setIsLoading] = React.useState(false)
  // Counts what makes an answer on its way out of date.
  const turn = React.useRef(0)

  const hide = React.useCallback(() => {
    turn.current += 1
    setValue(null)
    setSecondsLeft(0)
    setIsLoading(false)
  }, [])

  // Never carry one credential's value over to another, or past the field.
  React.useEffect(
    () => () => {
      hide()
      if (hideShown === hide) hideShown = null
    },
    [credentialId, field, hide]
  )

  const isShown = value !== null
  React.useEffect(() => {
    if (!isShown) return
    const until = Date.now() + SHOWN_SECONDS * 1000
    const timer = setInterval(() => {
      const left = Math.ceil((until - Date.now()) / 1000)
      if (left <= 0) hide()
      else setSecondsLeft(left)
    }, 250)
    const onVisibility = () => {
      if (document.visibilityState === 'hidden') hide()
    }
    window.addEventListener('blur', hide)
    window.addEventListener('pagehide', hide)
    document.addEventListener('visibilitychange', onVisibility)
    return () => {
      clearInterval(timer)
      window.removeEventListener('blur', hide)
      window.removeEventListener('pagehide', hide)
      document.removeEventListener('visibilitychange', onVisibility)
    }
  }, [isShown, hide])

  /** Asks for the value and shows it. Rejects when the server refuses. */
  const show = React.useCallback(async () => {
    if (hideShown && hideShown !== hide) hideShown()
    hideShown = hide
    turn.current += 1
    const mine = turn.current
    setIsLoading(true)
    try {
      const res = await revealCredential(credentialId, field)
      if (mine !== turn.current || document.hidden || !document.hasFocus()) return
      if (!res?.secret_value) throw new Error('No secret returned')
      setSecondsLeft(SHOWN_SECONDS)
      setValue(res.secret_value)
    } finally {
      if (mine === turn.current) setIsLoading(false)
    }
  }, [credentialId, field, hide])

  return { value, secondsLeft, isLoading, show, hide }
}
