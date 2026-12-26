import useSWR from 'swr'
import { fetcher } from '@/lib/api/client'
import { tenantEndpoints } from '@/lib/api/endpoints'
import type { LastModelChangeResponse } from '../types/settings.types'

/** What the newest priority model did to the organization's open findings. */
export function useLastModelChange(tenantIdOrSlug: string | undefined) {
  const { data } = useSWR<LastModelChangeResponse>(
    tenantIdOrSlug ? tenantEndpoints.lastModelChange(tenantIdOrSlug) : null,
    fetcher,
    { revalidateOnFocus: false, dedupingInterval: 60000 }
  )
  return data?.change ?? null
}
