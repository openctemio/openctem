'use client'

import { Badge } from '@/components/ui/badge'
import { useTranslation } from '@/context/i18n-provider'
import { EmptyCell } from '@/features/shared/components/empty-cell'

/** A simulation result. Theme tokens only: a bypass is the one outcome worth colouring. */
export function SimulationResultBadge({ result }: { result: string }) {
  const { t } = useTranslation()
  if (!result) return <EmptyCell />
  const bypassed = result === 'bypassed'
  return (
    <Badge
      variant={bypassed ? 'outline' : 'secondary'}
      className={bypassed ? 'capitalize text-destructive' : 'capitalize'}
    >
      {t(`validation.simulation.result.${result}`, result)}
    </Badge>
  )
}
