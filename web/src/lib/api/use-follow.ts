'use client'

/**
 * Reads something again for as long as it is under way.
 *
 * SWR asks a `refreshInterval` function once when the page opens, before the
 * first answer is there. A function that says 0 then ("no data, nothing runs")
 * ends the polling for good, so a page opened on running work stood still
 * whenever the first read took a moment. SWR also stops at a failed read once
 * its own few retries are used up. This hook has neither gap:
 *
 * - before the first answer, and after a failed read, it reads again;
 * - `every` is asked after each read, also one that brought the same answer (it
 *   may look at the clock): how long until the next read, 0 when the work has
 *   ended and there is nothing more to ask;
 * - when an answer changes from ended to running, the reads begin again;
 * - a hidden tab does not ask, and a refusal (a 4xx) is not asked again.
 *
 * `every` sees answers only, never undefined: what to do without one is
 * decided here, once. A plain number is SWR's own fixed interval, for a caller
 * that follows nothing.
 */
import { useEffect, useRef, useState } from 'react'
import useSWR, { type Fetcher, type SWRConfiguration, type SWRResponse } from 'swr'

/** How long until a read that has not answered, or has failed, is tried again. */
export const FOLLOW_RETRY_MS = 5_000
/** A read that keeps failing is tried less and less often, down to this. */
const SLOWEST_RETRY_MS = 60_000

/** The server's no: missing, not allowed or not valid. Asking again does not change it. */
function refused(error: unknown): boolean {
  const status = (error as { statusCode?: unknown } | undefined)?.statusCode
  return typeof status === 'number' && status >= 400 && status < 500 && status !== 429
}

export function useFollow<T>(
  key: string | null,
  read: Fetcher<T, string>,
  every: number | ((answer: T) => number),
  config?: Omit<SWRConfiguration<T>, 'refreshInterval'>
): SWRResponse<T> {
  const follows = typeof every === 'function'
  const [interval, setInterval] = useState(FOLLOW_RETRY_MS)
  const swr = useSWR<T>(key, read, {
    ...config,
    refreshInterval: follows ? interval : every,
    refreshWhenHidden: false,
  })
  const { data, error, isValidating, mutate } = swr

  // SWR keeps the same `data` when an answer is equal, so the end of a read,
  // not a new `data`, is what asks `every`. Once per read: its answer may
  // change with the clock, so asking on every render would never settle.
  const [seen, setSeen] = useState<{ data?: T; error?: unknown; reading: boolean }>()
  if (
    follows &&
    (!seen || seen.data !== data || seen.error !== error || seen.reading !== isValidating)
  ) {
    setSeen({ data, error, reading: isValidating })
    if (refused(error)) setInterval(0)
    else setInterval(data === undefined ? FOLLOW_RETRY_MS : every(data))
  }

  // SWR does not poll a key whose last read failed.
  const failures = useRef(0)
  useEffect(() => {
    if (!error) failures.current = 0
    if (!key || !follows || !error || isValidating || refused(error)) return
    const wait = Math.min(FOLLOW_RETRY_MS * 2 ** failures.current++, SLOWEST_RETRY_MS)
    let waiting = false
    const ask = () => {
      if (document.visibilityState === 'hidden') {
        waiting = true
        return
      }
      waiting = false
      void mutate()
    }
    const timer = window.setTimeout(ask, wait)
    const shown = () => {
      if (waiting) ask()
    }
    document.addEventListener('visibilitychange', shown)
    return () => {
      window.clearTimeout(timer)
      document.removeEventListener('visibilitychange', shown)
    }
  }, [key, follows, error, isValidating, mutate])

  return swr
}
