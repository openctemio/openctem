'use client'

/**
 * A campaign's kind ("Test", "Fix") as the shared classification tag: the
 * word only, so colour is never a cue and the kind looks like the asset type
 * and the tool tags of the other lists.
 */

import { Tag } from '@/components/ui/tag'
import { cn } from '@/lib/utils'
import type { CampaignKind } from '../api/campaigns-api'
import { useKindLabel } from '../lib/labels'

export function CampaignKindBadge({ kind, className }: { kind: CampaignKind; className?: string }) {
  const kindLabel = useKindLabel()
  return (
    <span data-slot="campaign-kind" data-kind={kind} className={cn('inline-flex', className)}>
      <Tag variant="plain" label={kindLabel(kind)} />
    </span>
  )
}
