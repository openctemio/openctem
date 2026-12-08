'use client'

import useSWR from 'swr'
import { adminFetcher } from '@console/lib/admin-api/client'
import type { KeyInventory } from '../types'

/** The Keys and trust page's data (read-only), refreshed every five minutes while open. */
export function useKeyInventory(enabled = true) {
  return useSWR<KeyInventory>(enabled ? '/keys' : null, adminFetcher, {
    refreshInterval: 300_000,
    keepPreviousData: true,
  })
}
