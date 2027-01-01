'use client'

/** The open findings card for a page that shows nothing else of the summary. */

import { useTenant } from '@/context/tenant-provider'
import { useOpenSummary } from '../hooks/use-ctem-dashboard'
import { OpenFindingsCard } from './open-findings-card'

export function CurrentOpenFindings() {
  const { currentTenant } = useTenant()
  const tenantId = currentTenant?.id ?? null
  const { data: summary } = useOpenSummary(tenantId)
  return (
    <OpenFindingsCard
      tenantId={tenantId ?? ''}
      open={summary?.open}
      neverFound={summary?.never_found}
    />
  )
}
