'use client'

/**
 * A suggestion's risk points with what they mean (the legend and this
 * suggestion's parts in the tooltip): the risk accepting it removes.
 */

import { useTranslation } from '@/context/i18n-provider'
import { HintText } from '@/components/ui/hint-text'
import type { RemediationSuggestion } from '../api/types'
import { riskPartsList } from '../lib/hub'

export function RiskPoints({
  suggestion: s,
}: {
  suggestion: Pick<RemediationSuggestion, 'risk_points' | 'risk_parts'>
}) {
  const { t } = useTranslation()
  const parts = riskPartsList(s)
  return (
    <HintText
      aria-label={t('remediationHub.risk.aria', undefined, { n: s.risk_points })}
      hint={
        <span className="grid gap-1">
          <span>{t('remediationHub.risk.explain')}</span>
          {parts.length > 0 && (
            <span>
              {t('remediationHub.risk.parts', undefined, {
                parts: parts.map((p) => `${p.label} ×${p.count}`).join(', '),
              })}
            </span>
          )}
        </span>
      }
    >
      {t('remediationHub.risk.points', undefined, { n: s.risk_points })}
    </HintText>
  )
}
