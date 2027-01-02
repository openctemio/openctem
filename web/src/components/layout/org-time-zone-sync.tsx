'use client'

import { useEffect } from 'react'
import useSWR from 'swr'
import { ORG_TIME_ZONE_KEY } from '@/context/bootstrap-session'
import { setOrgTimeZone } from '@/features/sla/lib/org-time-zone'

/**
 * Keeps due dates in the organization's time zone. Renders nothing and sends
 * no request: the bootstrap carries the zone, and the cache is the current
 * organization's.
 */
export function OrgTimeZoneSync() {
  const { data: timeZone } = useSWR<string | null>(ORG_TIME_ZONE_KEY, null, {
    revalidateOnFocus: false,
    revalidateOnReconnect: false,
    keepPreviousData: false,
  })

  useEffect(() => {
    setOrgTimeZone(timeZone ?? undefined)
  }, [timeZone])

  return null
}
