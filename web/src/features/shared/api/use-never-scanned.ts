import { useMemo } from 'react'
import useSWR from 'swr'
import { get } from '@/lib/api/client'

interface ScoredRow {
  id: string
  riskScore: number
  assetCount: number
  findingCount?: number | null
  /** Assets no scan reached yet; absent = not known. */
  neverScanned?: number
  /** The count is still being read. */
  neverScannedPending?: boolean
}

/**
 * Adds to each asset group or business unit how many of its assets no scan
 * reached yet. A request of its own: the server looks at every member, so the
 * list is shown first and the risk of a 0 says "Not known yet" until this one
 * answers. It is sent only when a loaded row has a 0 to explain.
 */
export function useNeverScanned<T extends ScoredRow>(
  kind: 'asset-groups' | 'business-units',
  loaded: T[],
  /** Only this group (its own page). */
  id?: string
): { rows: T[]; refresh: () => void } {
  const needed = loaded.some((r) => !r.riskScore && !r.findingCount && r.assetCount > 0)
  const { data, error, mutate } = useSWR<{ counts?: Record<string, number> }>(
    needed ? `/api/v1/${kind}/never-scanned${id ? `?id=${encodeURIComponent(id)}` : ''}` : null,
    (url: string) => get<{ counts?: Record<string, number> }>(url),
    { revalidateOnFocus: false }
  )
  const pending = needed && !data && !error
  const rows = useMemo(
    () =>
      loaded.map((r) => ({
        ...r,
        neverScanned: data?.counts?.[r.id],
        neverScannedPending: pending,
      })),
    [loaded, data, pending]
  )
  return { rows, refresh: () => void mutate() }
}
