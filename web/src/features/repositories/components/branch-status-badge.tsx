'use client'

import { HealthStatus } from '@/components/ui/health-status'
import { useTranslation } from '@/context/i18n-provider'
import type { HealthState } from '@/lib/health-colors'
import { BRANCH_STATUS_LABELS, type BranchStatus } from '../types/repository.types'

const BRANCH_HEALTH: Record<BranchStatus, HealthState> = {
  passed: 'ok',
  failed: 'down',
  warning: 'warn',
  scanning: 'run',
  scanned: 'ok',
  not_scanned: 'off',
}

/** The scan result of a branch: a machine state, so a HealthStatus (nothing spins). */
export function BranchStatusBadge({ status }: { status: BranchStatus }) {
  const { t } = useTranslation()
  return (
    <HealthStatus
      state={BRANCH_HEALTH[status]}
      value={status}
      label={t(`repositories.branchStatus.${status}`, BRANCH_STATUS_LABELS[status])}
    />
  )
}
