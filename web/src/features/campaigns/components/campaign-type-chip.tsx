'use client'

import { Tag } from '@/components/ui/tag'
import { useTypeLabel } from '../lib/labels'

/** The type of a campaign (Pentest, Red team, ...), shown beside its stage. */
export function CampaignTypeChip({ type }: { type: string }) {
  const typeLabel = useTypeLabel()
  return (
    <span data-testid="campaign-type-chip" className="inline-flex">
      <Tag label={typeLabel(type)} />
    </span>
  )
}
