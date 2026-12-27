'use client'

import { useMemo } from 'react'
import { useFindingsApi } from './use-findings-api'
import type { ApiPracticeCounts, FindingApiFilters } from './finding-api.types'
import type { FindingPractice } from '../lib/practice'

/** The include value of GET /findings that adds practice_counts to the page. */
export const INCLUDE_PRACTICE_COUNTS = 'practice_counts'

/** The practice switch's counts as a map, plus the two main slices. */
export interface PracticeCounts {
  byPractice: Partial<Record<FindingPractice, number>>
  vulnerabilities: number
  total: number
}

export function toPracticeCounts(raw: ApiPracticeCounts): PracticeCounts {
  const byPractice: Partial<Record<FindingPractice, number>> = {}
  for (const p of raw.practices ?? []) byPractice[p.practice as FindingPractice] = p.count
  return { byPractice, vulnerabilities: raw.vulnerabilities, total: raw.total }
}

/**
 * Which practices hold findings under the list's filter, for the practice menu.
 *
 * A request of its own for one row with the counts (GET /findings?per_page=1&
 * include=practice_counts): the list's filter with its practice condition left
 * out, counted as the caller (tenant, data scope and pentest membership). The
 * caller enables it once the rows have answered: on a large organization the
 * counts take longer than the rows, which never wait for them. Every page of a
 * filter shares the answer. An fq filter has no counts: POST /findings/search
 * answers the rows only.
 */
export function usePracticeCounts(
  apiFilters: FindingApiFilters,
  { enabled }: { enabled: boolean }
): PracticeCounts | undefined {
  const filters = useMemo(
    (): FindingApiFilters => ({
      ...apiFilters,
      page: 1,
      per_page: 1,
      sort: undefined,
      include: INCLUDE_PRACTICE_COUNTS,
      count: 'capped',
    }),
    [apiFilters]
  )
  const { data } = useFindingsApi(filters, {
    enabled: enabled && !apiFilters.fq,
    // The menu lists the fixed practices when this fails; a toast would be noise.
    onError: () => {},
  })
  const raw = data?.practice_counts
  return useMemo(() => (raw ? toPracticeCounts(raw) : undefined), [raw])
}
