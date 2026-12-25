'use client'

/** The finding itself, the way triage shows it, without anything the AI said. */
import { useState } from 'react'

import { useTranslation } from '@/context/i18n-provider'
import { useFindingApi } from '@/features/findings/api/use-findings-api'
import {
  TriageFindingSkeleton,
  TriageFindingView,
} from '@/features/findings/components/triage/triage-finding-view'
import { ErrorState } from '@/features/shared/components/error-state'

export function FindingPanel({ findingId }: { findingId: string }) {
  const { t } = useTranslation()
  const { data, error, mutate } = useFindingApi(findingId)
  const [evidenceOf, setEvidenceOf] = useState<string | null>(null)
  if (error && !data) {
    return (
      <ErrorState
        title={t('aiWork.finding', 'Finding')}
        error={error}
        onRetry={() => void mutate()}
      />
    )
  }
  if (!data) return <TriageFindingSkeleton />
  return (
    <TriageFindingView
      finding={data}
      showEvidence={evidenceOf === findingId}
      onToggleEvidence={() => setEvidenceOf((v) => (v === findingId ? null : findingId))}
      onOpenPage={() =>
        window.open(`/findings/${encodeURIComponent(findingId)}`, '_blank', 'noopener')
      }
    />
  )
}
