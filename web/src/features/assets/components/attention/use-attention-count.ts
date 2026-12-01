import useSWR from 'swr'
import { assetListKey, useAssets } from '../../hooks/use-assets'
import { useDedupReviews } from '../../api/use-asset-dedup'
import { useSuggestionCount } from '@/features/relationships/api/use-relationship-suggestions'
import type { AttentionReasonDef } from '@/config/section-tabs'
import { attentionCountQuery, type AttentionReason } from './attention-filters'

const ASSET_REASONS: readonly string[] = [
  'validate_primary',
  'decide_monitoring',
  'no_owner',
  'context',
  'unscanned',
]

/**
 * How many items a reason holds, or `undefined` while loading or when
 * `enabled` is false (nothing is requested then). Every figure comes from the
 * list endpoint the queue itself reads, so it is scoped to what the reader may
 * open: never a count of assets they cannot see. Only the request for this
 * reason is sent.
 *
 * `cacheOnly` (asset reasons): send nothing, show the figure only when this
 * tab already holds the same answer (a page that does not need the count for
 * itself, such as the Assets tab strip on Groups).
 */
export function useAttentionCount(
  id: AttentionReasonDef['id'],
  enabled = true,
  opts: { cacheOnly?: boolean } = {}
): number | undefined {
  return useAttentionCountInfo(id, enabled, opts).count
}

/** A reason's count and whether the server stopped counting (asset reasons cap at 10,000). */
export interface AttentionCountInfo {
  count: number | undefined
  capped: boolean
}

/** `useAttentionCount` with the capped flag. */
export function useAttentionCountInfo(
  id: AttentionReasonDef['id'],
  enabled = true,
  { cacheOnly = false }: { cacheOnly?: boolean } = {}
): AttentionCountInfo {
  const isAsset = ASSET_REASONS.includes(id)
  const query = attentionCountQuery(
    isAsset ? (id as AttentionReason) : 'no_owner',
    !(enabled && isAsset && !cacheOnly)
  )
  const assets = useAssets(query)
  // No fetcher: reads the cache entry `useAssets` fills for the same query.
  const cached = useSWR<{ total?: number; total_capped?: boolean }>(
    enabled && isAsset && cacheOnly ? assetListKey(query) : null,
    null,
    { revalidateOnFocus: false, revalidateIfStale: false, revalidateOnMount: false }
  )
  const suggestions = useSuggestionCount(enabled && id === 'relationships')
  const duplicates = useDedupReviews(enabled && id === 'duplicates')
  if (!enabled) return { count: undefined, capped: false }
  if (isAsset && cacheOnly)
    return {
      count: cached.data ? (cached.data.total ?? 0) : undefined,
      capped: cached.data?.total_capped === true,
    }
  if (isAsset)
    return {
      count: assets.hasLoaded ? assets.total : undefined,
      capped: assets.hasLoaded && assets.totalCapped === true,
    }
  if (id === 'relationships') return { count: suggestions.data?.count, capped: false }
  return {
    count: duplicates.data
      ? (duplicates.data.total ?? duplicates.data.data?.length ?? 0)
      : undefined,
    capped: false,
  }
}

/** Every reason, in the registry's order (the order of the list). */
export const ATTENTION_REASON_IDS: readonly AttentionReasonDef['id'][] = [
  'validate_primary',
  'decide_monitoring',
  'unscanned',
  'no_owner',
  'context',
  'relationships',
  'duplicates',
]

/**
 * Every reason's count, for the reasons the reader may open (`visible`), and
 * how many of them have work: the Needs attention tab's number. One request
 * per reason, each the one-row read of the reason's own list (capped at
 * 10,000 by the server), shared with the list rows through the cache.
 */
export function useAttentionSummary(
  visible: ReadonlySet<string>,
  enabled = true,
  opts: { cacheOnly?: boolean } = {}
): {
  counts: Partial<Record<AttentionReasonDef['id'], AttentionCountInfo>>
  /** Reasons with at least one item; `undefined` until every visible count is known. */
  withWork: number | undefined
} {
  const on = (id: AttentionReasonDef['id']) => enabled && visible.has(id)
  // One call per reason in a fixed order (hooks never run in a loop).
  const validatePrimary = useAttentionCountInfo('validate_primary', on('validate_primary'), opts)
  const decideMonitoring = useAttentionCountInfo('decide_monitoring', on('decide_monitoring'), opts)
  const unscanned = useAttentionCountInfo('unscanned', on('unscanned'), opts)
  const noOwner = useAttentionCountInfo('no_owner', on('no_owner'), opts)
  const context = useAttentionCountInfo('context', on('context'), opts)
  const relationships = useAttentionCountInfo('relationships', on('relationships'), opts)
  const duplicates = useAttentionCountInfo('duplicates', on('duplicates'), opts)
  const all = {
    validate_primary: validatePrimary,
    decide_monitoring: decideMonitoring,
    unscanned,
    no_owner: noOwner,
    context,
    relationships,
    duplicates,
  }
  const counts: Partial<Record<AttentionReasonDef['id'], AttentionCountInfo>> = {}
  let known = true
  let withWork = 0
  for (const id of ATTENTION_REASON_IDS) {
    if (!on(id)) continue
    counts[id] = all[id]
    if (all[id].count === undefined) known = false
    else if ((all[id].count ?? 0) > 0) withWork += 1
  }
  return { counts, withWork: enabled && known ? withWork : undefined }
}

/**
 * Re-reads every asset reason's count (after a bulk change: an owner set
 * here can empty "No owner" and leave the others as they were).
 */
export function refreshAttentionCounts(mutate: (key: string) => unknown) {
  for (const id of ASSET_REASONS) {
    void mutate(assetListKey(attentionCountQuery(id as AttentionReason, false)))
  }
}
