'use client'

/**
 * The finding's latest AI run, kept current. The socket only says that
 * something changed; what changed is always read again, with the reader's
 * rights. While a run is open it is also read every 30 seconds, so a lost
 * event costs 30 seconds and not for ever; without the socket, sooner.
 */

import { useState } from 'react'
import { useTriageChannel } from '@/hooks/use-websocket'
import { useTriageResult } from '../api'
import { triagePollInterval } from '../lib/poll-interval'

const CONNECTED_ASK_MS = 30_000

export function isOpenRun(status: string | null | undefined): boolean {
  return status === 'pending' || status === 'processing'
}

export function useLiveTriage(findingId: string | null, initialStatus?: string | null) {
  const [every, setEvery] = useState(0)
  const { data, mutate } = useTriageResult(findingId, {
    refreshInterval: every,
    revalidateOnMount: true,
    revalidateOnFocus: true,
  })
  const { isSubscribed } = useTriageChannel(findingId, { onData: () => void mutate() })

  let next = 0
  if (isOpenRun(data?.status ?? initialStatus)) {
    // Without the socket: every 10 seconds, or less often when the run is
    // known to wait long.
    next = isSubscribed ? CONNECTED_ASK_MS : triagePollInterval(4, data?.waiting?.aboutSeconds)
  }
  if (next !== every) setEvery(next)

  return { data, mutate }
}
