'use client'

import useSWR from 'swr'
import { adminFetcher } from '@console/lib/admin-api/client'
import type { KeyInventory } from '../types'

/** The Keys and trust page's data (read-only); SWR revalidates it when the tab regains focus. */
export function useKeyInventory(enabled = true) {
  return useSWR<KeyInventory>(enabled ? '/keys' : null, adminFetcher, {
    keepPreviousData: true,
  })
}
