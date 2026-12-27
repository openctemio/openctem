'use client'

/**
 * The entries of a finding's newest page that no event announced (scans,
 * deadlines and rules write in bulk), read at an interval beside the paged
 * feed. Only the first page is read, and its entries are added to the feed as
 * live ones are: reading it into the paged feed would drop the entries it
 * pushes to a second page that is not read again.
 */

import { useEffect, useState } from 'react'
import { get } from '@/lib/api/client'
import {
  firstActivitiesPageKey,
  mapActivity,
  type ApiFindingActivityListResponse,
} from '../api/use-finding-activities-api'
import type { Activity } from '../types'

/** The server refused the reader: asking again gives the same answer. */
function isRefused(error: unknown): boolean {
  const status = (error as { statusCode?: number } | undefined)?.statusCode
  return status === 403 || status === 404
}

interface Options {
  /** Milliseconds between two reads; 0 reads nothing (the panel is closed). */
  refreshInterval: number
  /** Changes whenever something else read the feed: the wait starts again. */
  readCount: number
  /** What the last read of the feed failed with, if it did. */
  feedError?: unknown
}

export function useNewestActivities(
  findingId: string | null,
  { refreshInterval, readCount, feedError }: Options
): { newest: Activity[]; error: unknown } {
  const [read, setRead] = useState<{ id: string; entries: Activity[] } | null>(null)
  const [refusal, setRefusal] = useState<{ id: string; at: number; error: unknown } | null>(null)
  // A refusal holds until the feed is read again: the panel opened, a retry.
  const refused = refusal && refusal.id === findingId && refusal.at === readCount ? refusal : null
  const stop = !findingId || !refreshInterval || !!refused || isRefused(feedError)

  useEffect(() => {
    if (stop || !findingId) return
    let ended = false
    let due = false
    let timer: ReturnType<typeof setTimeout>
    const wait = () => {
      timer = setTimeout(() => void readFirstPage(), refreshInterval)
    }
    const readFirstPage = async () => {
      // A hidden tab reads nothing; it reads once when it is shown again.
      due = document.hidden
      if (due) return
      try {
        const page = await get<ApiFindingActivityListResponse>(firstActivitiesPageKey(findingId))
        if (ended) return
        setRead({ id: findingId, entries: (page.data ?? []).map(mapActivity) })
      } catch (error) {
        if (ended) return
        if (isRefused(error)) {
          setRefusal({ id: findingId, at: readCount, error })
          return
        }
      }
      wait()
    }
    const onVisibility = () => {
      if (due && !document.hidden) void readFirstPage()
    }
    wait()
    document.addEventListener('visibilitychange', onVisibility)
    return () => {
      ended = true
      clearTimeout(timer)
      document.removeEventListener('visibilitychange', onVisibility)
    }
  }, [stop, findingId, refreshInterval, readCount])

  return { newest: read?.id === findingId ? read.entries : [], error: refused?.error }
}
