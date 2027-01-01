'use client'

import { useCallback, useEffect, useSyncExternalStore } from 'react'
import useSWR from 'swr'
import { unlockReasonFor } from '../lib/unlock-reason'
import type { AdminIdentity } from '../types'
import { fetchAdminSession, SESSION_KEY } from './session-query'

/**
 * What a confirmation takes from the session: whether the step-up window is
 * open now, and the reason of the current unlock. The session is read again
 * each time the confirmation opens: a window opened by the request before it
 * is not in an older answer. Nothing is read unless `enabled`.
 */
export function useStepUpWindow(open: boolean, enabled: boolean) {
  const { data, mutate } = useSWR<AdminIdentity | null>(
    enabled ? SESSION_KEY : null,
    fetchAdminSession,
    { shouldRetryOnError: false }
  )
  useEffect(() => {
    if (open && enabled) void mutate()
  }, [open, enabled, mutate])

  const until = data?.step_up_until ? Date.parse(data.step_up_until) : NaN
  // Renders again when the window closes, so the code field comes back.
  const subscribe = useCallback(
    (closed: () => void) => {
      const left = until - Date.now()
      if (!(left > 0)) return () => {}
      const timer = setTimeout(closed, left)
      return () => clearTimeout(timer)
    },
    [until]
  )
  const windowOpen = useSyncExternalStore(
    subscribe,
    () => enabled && until > Date.now(),
    () => false
  )

  const refresh = useCallback(() => void (enabled && mutate()), [enabled, mutate])
  return {
    windowOpen,
    unlockReason: enabled ? unlockReasonFor(data?.elevated_until) : '',
    refresh,
  }
}
