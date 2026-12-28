import type { ExposureChain } from '../hooks/use-exposure-chains'

/** The list offers its search and filter from this many assets on. */
export const SEARCH_FROM_ROWS = 6

const SHOW_FILTERS = ['kev', 'crown', 'direct'] as const
export type ShowFilter = (typeof SHOW_FILTERS)[number]

export function isShowFilter(v: string): v is ShowFilter {
  return (SHOW_FILTERS as readonly string[]).includes(v)
}

/**
 * The rows whose asset, or a step the viewer may see on the way to it, has the
 * text in its name, and that pass the filter; in the order given.
 */
export function narrowRows(
  rows: ExposureChain[],
  search: string,
  show: ShowFilter | ''
): ExposureChain[] {
  const text = search.trim().toLowerCase()
  return rows.filter((r) => {
    if (show === 'kev' && r.kevCount === 0) return false
    if (show === 'crown' && !r.isCrownJewel) return false
    if (show === 'direct' && r.hops.length > 1) return false
    return !text || r.hops.some((h) => !h.hidden && h.name.toLowerCase().includes(text))
  })
}
