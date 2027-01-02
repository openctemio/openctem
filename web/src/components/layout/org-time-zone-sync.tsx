'use client'

import { useEffect } from 'react'
import { useTenant } from '@/context/tenant-provider'
import { useTenantSettings } from '@/features/organization/api/use-tenant-settings'
import { setOrgTimeZone } from '@/features/sla/lib/org-time-zone'

/** Keeps due dates in the organization's time zone. Renders nothing. */
export function OrgTimeZoneSync() {
  const { currentTenant } = useTenant()
  const { settings } = useTenantSettings(currentTenant?.id)
  const timeZone = settings?.general?.timezone

  useEffect(() => {
    setOrgTimeZone(timeZone)
  }, [timeZone])

  return null
}
