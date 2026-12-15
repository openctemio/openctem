'use client'

import { useCallback, useEffect, useState } from 'react'
import { parseRetryAfter } from '@/lib/api/rate-limit-backoff'

/**
 * After a rate-limit answer that carries a retry time (Retry-After, seconds
 * or a date), the submit button waits for it: `secondsLeft` counts down to
 * zero and the form disables the button meanwhile. Without a retry time
 * nothing is disabled (the form says the answer only and the person retries
 * when ready): a guessed wait would be a lie.
 */
export function useRetryCountdown() {
  const [until, setUntil] = useState(0)
  const [now, setNow] = useState(() => Date.now())

  useEffect(() => {
    if (until <= Date.now()) return
    const id = setInterval(() => {
      const t = Date.now()
      setNow(t)
      if (t >= until) clearInterval(id)
    }, 1000)
    return () => clearInterval(id)
  }, [until])

  const start = useCallback((retryAfter: string | null | undefined) => {
    if (!retryAfter) return
    const t = Date.now()
    setNow(t)
    setUntil(t + parseRetryAfter(retryAfter, t))
  }, [])

  const secondsLeft = Math.max(0, Math.ceil((until - now) / 1000))
  return { secondsLeft, start }
}
