'use client'

import { useTranslation } from '@/context/i18n-provider'
import { EmptyCell } from '@/features/shared/components/empty-cell'
import { TonePill } from '@/features/shared/components/tone-pill'

/** A simulation result: a bypass is the one outcome worth colouring. */
export function SimulationResultBadge({ result }: { result: string }) {
  const { t } = useTranslation()
  if (!result) return <EmptyCell />
  return (
    <TonePill
      tone={result === 'bypassed' ? 'destructive' : 'muted'}
      label={t(`validation.simulation.result.${result}`, result)}
      state={result}
    />
  )
}
