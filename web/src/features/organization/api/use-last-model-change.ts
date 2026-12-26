import useSWR from 'swr'
import { fetcher } from '@/lib/api/client'
import { tenantEndpoints } from '@/lib/api/endpoints'
import type { LastModelChangeResponse } from '../types/settings.types'

/** What the newest priority model did to the organization's open findings. */
export function useLastModelChange(tenantIdOrSlug: string | undefined) {
  const { data, error, mutate } = useSWR<LastModelChangeResponse>(
    tenantIdOrSlug ? tenantEndpoints.lastModelChange() : null,
    fetcher,
    { revalidateOnFocus: false, dedupingInterval: 60000 }
  )
  return { change: data?.change ?? null, error: error as unknown, retry: () => void mutate() }
}
