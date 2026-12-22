'use client'

/**
 * A campaign's kind as a dot and a word ("Test", "Fix"): never a coloured
 * card edge, and the word always there, so colour is never the only cue.
 */

import { cn } from '@/lib/utils'
import type { CampaignKind } from '../api/campaigns-api'
import { useKindLabel } from '../lib/labels'

const DOT: Record<CampaignKind, string> = {
  test: 'bg-info',
  fix: 'bg-warning',
}

export function CampaignKindBadge({ kind, className }: { kind: CampaignKind; className?: string }) {
  const kindLabel = useKindLabel()
  return (
    <span
      data-slot="campaign-kind"
      data-kind={kind}
      className={cn('inline-flex items-center gap-1.5 whitespace-nowrap text-sm', className)}
    >
      <span aria-hidden="true" className={cn('size-2 shrink-0 rounded-full', DOT[kind])} />
      {kindLabel(kind)}
    </span>
  )
}
