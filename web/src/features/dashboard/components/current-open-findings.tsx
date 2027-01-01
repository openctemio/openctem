'use client'

/** The open findings card for a page that does not read the summary itself. */

import { useTenant } from '@/context/tenant-provider'
import { useExecutiveSummary } from '../hooks/use-ctem-dashboard'
import { OpenFindingsCard } from './open-findings-card'

export function CurrentOpenFindings() {
  const { currentTenant } = useTenant()
  const tenantId = currentTenant?.id ?? null
  const { data: summary } = useExecutiveSummary(tenantId)
  return (
    <OpenFindingsCard
      tenantId={tenantId ?? ''}
      open={summary?.open}
      neverFound={summary?.findings_total === 0 && summary.findings_resolved_period === 0}
    />
  )
}
