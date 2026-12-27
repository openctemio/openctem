'use client'

/**
 * What a rule that chooses assets matches now, for the person looking: the
 * API counts inside their data scope and stores nothing. The last answer stays
 * on screen until the next one arrives; `pending` says it is an older one.
 */

import useSWR from 'swr'
import { post } from '@/lib/api/client'
import { useDebounce } from '@/hooks/use-debounce'
import { useTenant } from '@/context/tenant-provider'
import { Permission, usePermissions } from '@/lib/permissions'
import { hasHiddenCondition, type AssetSelectionDocument } from '../lib/asset-selection'

export interface SelectionPreview {
  matched: number
  matched_capped: boolean
  out_of_scope: number
  not_covered: number
  limit: number
  over_limit: boolean
  sample: { id: string; name: string; type: string }[]
}

const TYPING_PAUSE_MS = 500

export function useSelectionPreview(selection: AssetSelectionDocument | null | undefined) {
  const { currentTenant } = useTenant()
  const { can } = usePermissions()
  // A rule shown with a condition left out is a view: the API counts rules only.
  const body = selection && !hasHiddenCondition(selection) ? JSON.stringify(selection) : ''
  const settled = useDebounce(body, TYPING_PAUSE_MS)
  const key =
    settled && body && currentTenant && can(Permission.AssetsRead)
      ? ['asset-selection-preview', currentTenant.id, settled]
      : null
  const { data, error, isLoading } = useSWR<SelectionPreview>(
    key,
    () =>
      post<SelectionPreview>('/api/v1/assets/selection/preview', {
        purpose: 'scan',
        selection: JSON.parse(settled),
      }),
    { revalidateOnFocus: false, shouldRetryOnError: false, keepPreviousData: true }
  )
  const pending = body !== settled || isLoading
  return { preview: body ? data : undefined, error: pending ? undefined : error, pending }
}
