'use client'

import { StatusChip } from '@/features/shared/components/status-chip'
import type { CampaignKind, CampaignStage } from '../api/campaigns-api'
import { STAGE_DOMAIN } from '../lib/labels'

/** A campaign's stage as the shared status lozenge, named for its kind ("Testing", "Fixing"). */
export function CampaignStageChip({
  kind,
  stage,
  className,
}: {
  kind: CampaignKind
  stage: CampaignStage
  className?: string
}) {
  return <StatusChip domain={STAGE_DOMAIN[kind]} value={stage} className={className} />
}
