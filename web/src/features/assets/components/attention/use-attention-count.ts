import useSWR, { type SWRConfiguration } from 'swr'
import { get } from '@/lib/api/client'
import type { components } from '@/lib/api/generated/api.types'
import type { AttentionReasonDef } from '@/config/section-tabs'

type AttentionSummaryResponse =
  components['schemas']['internal_infra_http_handler.AttentionSummaryResponse']

/** The one read behind the tab's number, the "N reasons need work" line and the reasons list. */
export const ATTENTION_SUMMARY_KEY = '/api/v1/assets/attention/summary'

/** A reason's count and whether the server stopped counting (the lists' own 10,000 cap). */
export interface AttentionCountInfo {
  count: number | undefined
  capped: boolean
}

/** Every reason, in the registry's order (the order of the list). */
export const ATTENTION_REASON_IDS: readonly AttentionReasonDef['id'][] = [
  'validate_primary',
  'decide_monitoring',
  'unscanned',
  'no_owner',
  'context',
  'missing_details',
  'missing_link',
  'owner_not_confirmed',
  'relationships',
  'duplicates',
]

const NO_REVALIDATE: SWRConfiguration = {
  revalidateOnFocus: false,
  revalidateIfStale: false,
  revalidateOnMount: false,
}

/**
 * Every reason's count and how many have work (the Needs attention tab's
 * number), from ONE request: GET /assets/attention/summary counts each reason
 * with the filter its own list sends, for the reader's data scope, so a
 * number never covers assets the reader cannot open. Only the reasons the
 * reader may open (`visible`) are shown; a reason the server leaves out (the
 * relationships module is off) has no count and is not counted as work.
 *
 * `cacheOnly`: send nothing, show the figures only when this tab already holds
 * the answer (a page that does not need the count for itself, such as the
 * Assets tab strip on Groups).
 */
export function useAttentionSummary(
  visible: ReadonlySet<string>,
  enabled = true,
  { cacheOnly = false }: { cacheOnly?: boolean } = {}
): {
  counts: Partial<Record<AttentionReasonDef['id'], AttentionCountInfo>>
  /** Reasons with at least one item; `undefined` until the summary is known. */
  withWork: number | undefined
} {
  const { data } = useSWR<AttentionSummaryResponse>(
    enabled ? ATTENTION_SUMMARY_KEY : null,
    cacheOnly ? null : (url: string) => get<AttentionSummaryResponse>(url),
    cacheOnly ? NO_REVALIDATE : { revalidateOnFocus: false }
  )
  if (!enabled || !data) return { counts: {}, withWork: undefined }
  const counts: Partial<Record<AttentionReasonDef['id'], AttentionCountInfo>> = {}
  let withWork = 0
  for (const id of ATTENTION_REASON_IDS) {
    const c = data[id as keyof AttentionSummaryResponse]
    if (!visible.has(id) || !c) continue
    counts[id] = { count: c.count ?? 0, capped: c.capped === true }
    if ((c.count ?? 0) > 0) withWork += 1
  }
  return { counts, withWork }
}

/** Re-reads the counts (after a bulk change: an owner set here can empty "No owner"). */
export function refreshAttentionCounts(mutate: (key: string) => unknown) {
  void mutate(ATTENTION_SUMMARY_KEY)
}

/** The four inventory health figures (server/docs/architecture/inventory-health.md). */
export type InventoryHealthFigure =
  'missing_details' | 'missing_link' | 'duplicates' | 'not_seen_lately'

const HEALTH_FIGURES: readonly InventoryHealthFigure[] = [
  'missing_details',
  'missing_link',
  'duplicates',
  'not_seen_lately',
]

/**
 * The inventory health figures, from the same summary read as the Needs
 * attention counts (one request, shared cache), each its list's total in the
 * reader's data scope. `undefined` until the summary is known.
 */
export function useInventoryHealth(
  enabled = true
): Partial<Record<InventoryHealthFigure, { count: number; capped: boolean }>> | undefined {
  const { data } = useSWR<AttentionSummaryResponse>(
    enabled ? ATTENTION_SUMMARY_KEY : null,
    (url: string) => get<AttentionSummaryResponse>(url),
    { revalidateOnFocus: false }
  )
  if (!enabled || !data) return undefined
  const out: Partial<Record<InventoryHealthFigure, { count: number; capped: boolean }>> = {}
  for (const id of HEALTH_FIGURES) {
    const c = data[id as keyof AttentionSummaryResponse]
    if (c) out[id] = { count: c.count ?? 0, capped: c.capped === true }
  }
  return out
}
