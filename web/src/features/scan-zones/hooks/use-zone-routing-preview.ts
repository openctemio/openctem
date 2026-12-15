'use client'

/**
 * What a scan would do if it started now (POST /scan-zones/preview, the
 * trigger's own code, read-only). The Review's coverage box and the wizard's
 * own verdict read the same cached answer, so they cannot disagree.
 */

import { useEffect, useMemo, useState } from 'react'
import useSWR from 'swr'

import { previewScanZoneRouting } from '@/lib/api/scan-zone-hooks'
import type { ScanZonePreviewRequest } from '@/lib/api/scan-zone-types'

function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value)
  useEffect(() => {
    const timer = setTimeout(() => setV(value), ms)
    return () => clearTimeout(timer)
  }, [value, ms])
  return v
}

/** Targets or groups to ask about; nothing to ask for is no request. */
function hasSomethingToScan(request: ScanZonePreviewRequest): boolean {
  return request.targets.length > 0 || request.asset_group_ids.length > 0
}

export function useZoneRoutingPreview(request: ScanZonePreviewRequest, enabled: boolean) {
  const debounced = useDebounced(request, 400)
  const key = useMemo(
    () =>
      enabled && hasSomethingToScan(debounced)
        ? ['scan-zone-preview', JSON.stringify(debounced)]
        : null,
    [enabled, debounced]
  )
  const swr = useSWR(key, () => previewScanZoneRouting(debounced), {
    revalidateOnFocus: false,
    shouldRetryOnError: false,
  })
  return { key, request: debounced, ...swr }
}
