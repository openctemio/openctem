'use client'

import { useTranslation } from '@/context/i18n-provider'
import { LastChange } from '@/features/shared/components/last-change'
import type { ApiFindingLastChange } from '../api/finding-api.types'
import { lastChangeWords } from '../lib/finding-activity-items'
import { StepActor } from './detail/finding-who-did'

/** A finding's last change, its actor and words as the history writes them. */
export function FindingLastChange({
  change,
  size,
  onOpen,
}: {
  change?: ApiFindingLastChange
  size: 'cell' | 'full'
  onOpen?: () => void
}) {
  const { t } = useTranslation()
  return (
    <LastChange
      size={size}
      at={change?.at}
      who={change && <StepActor actor={change.by} />}
      what={change && lastChangeWords(change, t)}
      empty={t('findings.properties.noChange', 'Not in the history')}
      onOpen={onOpen}
      openLabel={t('findings.whoDid.history', 'View history')}
    />
  )
}
