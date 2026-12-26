import { useCallback } from 'react'
import { useTranslation } from '@/context/i18n-provider'
import { displayValue } from './attribute-sources'

const VALUE_KEY: Record<string, string> = {
  criticality: 'criticality',
  exposure: 'assets.exposure',
  data_classification: 'crownJewels.classification',
}

/** The value of a tracked attribute in the reader's language; one it does not know reads as sent. */
export function useAttributeValue(): (attribute: string, value: string) => string {
  const { t } = useTranslation()
  return useCallback(
    (attribute, value) => {
      if (value.trim() === '') return t('assets.attrSources.notSet', 'Not set')
      const prefix = VALUE_KEY[attribute]
      return prefix ? t(`${prefix}.${value}`, value) : displayValue(value)
    },
    [t]
  )
}
