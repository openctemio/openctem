'use client'

/**
 * Where a large AI work stands with one finding
 * (docs/specs/ai-check-findings.md). It comes with the read of the finding's AI
 * triage, which every place that shows it makes anyway, so it costs no request
 * of its own. Read again every 30 seconds only while such a work is to ask
 * about the finding.
 */
import { useModuleEnabled } from '@/features/integrations/api/use-tenant-modules'

import { useTriageResult, type FindingInCheck } from '../api'

export type { FindingInCheck }

// At module scope: SWR restarts its timer when the function changes.
const askAgain = (now?: { inWork?: FindingInCheck }) => (now?.inWork?.state ? 30_000 : 0)

export function useFindingInCheck(findingId: string): FindingInCheck | undefined {
  // Without the module nothing about AI is shown, and nothing is read.
  const moduleOn = useModuleEnabled('ai_triage')
  const { inWork } = useTriageResult(moduleOn ? findingId : null, { refreshInterval: askAgain })
  return inWork
}
