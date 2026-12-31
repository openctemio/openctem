'use client'

import { useCallback } from 'react'
import { useTranslation } from '@/context/i18n-provider'
import { getAssetTypeLabel } from '@/features/assets/lib/asset-type-icon'
import { useSeverityLabel } from '@/hooks/use-scale-labels'
import { SEVERITY_LEVELS, type SeverityLevel } from '@/lib/severity'

/**
 * A routing rule condition value as words. Only the screen changes: the rule
 * keeps the key. Values with no catalogue (tags, paths, sources) stay as typed.
 */
export function useRuleConditionValue(): (condition: string, value: string) => string {
  const { t } = useTranslation()
  const severity = useSeverityLabel()
  return useCallback(
    (condition, value) => {
      if (condition === 'asset_type') return getAssetTypeLabel(value, t)
      if (
        condition === 'finding_severity' &&
        (SEVERITY_LEVELS as readonly string[]).includes(value)
      ) {
        return severity(value as SeverityLevel)
      }
      return value
    },
    [t, severity]
  )
}
