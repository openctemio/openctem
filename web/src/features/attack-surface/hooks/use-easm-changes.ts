'use client'

import { useMemo } from 'react'
import useSWR from 'swr'
import useSWRInfinite from 'swr/infinite'
import { get } from '@/lib/api/client'
import type { EASMChangePage } from '@/lib/api/generated'
import { usePermissions, Permission } from '@/lib/permissions'
import { changeCountsRequestUrl, changesRequestUrl, type ChangeQuery } from '../lib/changes'

/**
 * Pages of typed attack-surface changes (GET /api/v1/easm/changes), newest
 * first, following next_cursor. Needs assets:read; the API narrows to the
 * caller's data scope. The relative window is fixed when the query changes,
 * so later pages continue the same window.
 */
export function useEASMChanges(q: ChangeQuery, enabled = true) {
  const { can } = usePermissions()
  const allowed = can(Permission.AssetsRead)
  const g = q.group
  const key = `${q.from ?? ''}|${q.to ?? ''}|${q.days}|${q.kinds.join(',')}|${q.grouped ? 1 : 0}|${g ? `${g.kind}/${g.detail}/${g.asset_id ?? ''}/${g.day ?? ''}` : ''}`
  // eslint-disable-next-line react-hooks/exhaustive-deps -- a new window starts when the query changes
  const now = useMemo(() => new Date(), [key])
  const { data, error, isLoading, isValidating, size, setSize, mutate } =
    useSWRInfinite<EASMChangePage>(
      (index, previous: EASMChangePage | null) => {
        if (!allowed || !enabled) return null
        if (index === 0) return changesRequestUrl(q, undefined, now)
        if (!previous?.next_cursor) return null
        return changesRequestUrl(q, previous.next_cursor, now)
      },
      get,
      // The first page is read again when a window or filter is opened again: its
      // URL stays the same all day, and a cached page would never show news.
      { revalidateOnFocus: false }
    )
  const pages = useMemo(() => data ?? [], [data])
  const first = pages[0]
  return {
    items: pages.flatMap((p) => p.items ?? []),
    groups: pages.flatMap((p) => p.groups ?? []),
    from: first?.from,
    to: first?.to,
    error,
    isLoading,
    allowed,
    loadingMore: isValidating && size > pages.length,
    hasMore: pages.length > 0 && !!pages[pages.length - 1]?.next_cursor,
    loadMore: () => setSize(size + 1),
    mutate,
  }
}

/**
 * The window's totals by kind. Asked for on their own: counting a large
 * inventory takes longer than reading the newest rows, and a list must not
 * wait for it. counts stays undefined until they arrive, and when the API
 * cannot count them in time.
 */
export function useEASMChangeCounts(q: ChangeQuery) {
  const { can } = usePermissions()
  const allowed = can(Permission.AssetsRead)
  const key = `${q.from ?? ''}|${q.to ?? ''}|${q.days}`
  // eslint-disable-next-line react-hooks/exhaustive-deps -- a new window starts when the window changes
  const url = useMemo(() => changeCountsRequestUrl(q, new Date()), [key])
  const { data, error, isLoading, mutate } = useSWR<EASMChangePage>(allowed ? url : null, get, {
    revalidateOnFocus: false,
    shouldRetryOnError: false,
  })
  return {
    counts: (data?.counts ?? undefined) as Record<string, number> | undefined,
    total: data?.total ?? 0,
    error,
    isLoading,
    mutate,
  }
}
