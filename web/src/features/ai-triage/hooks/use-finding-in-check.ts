'use client'

/**
 * Where a large AI work stands with one finding
 * (docs/specs/ai-check-findings.md). It comes with the read of the finding's AI
 * triage, which every place that shows it makes anyway, so it costs no request
 * of its own. Read again every 30 seconds while such a work is to ask about the
 * finding, and every minute otherwise: a work that begins while the page is open
 * shows without a reload.
 */
import { useModuleEnabled } from '@/features/integrations/api/use-tenant-modules'

import { useTriageResult, type FindingInCheck } from '../api'

export type { FindingInCheck }

const askAgain = (now: { inWork?: FindingInCheck }) => (now.inWork?.state ? 30_000 : 60_000)

export function useFindingInCheck(findingId: string): FindingInCheck | undefined {
  // Without the module nothing about AI is shown, and nothing is read.
  const moduleOn = useModuleEnabled('ai_triage')
  const { inWork } = useTriageResult(moduleOn ? findingId : null, { follow: askAgain })
  return inWork
}
