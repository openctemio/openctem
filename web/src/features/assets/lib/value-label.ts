import type { ComparedField } from './asset-conflict'

type Translate = (key: string, fallback?: string) => string

/** A field's stored value in the words the form uses for it. */
export function valueLabel(t: Translate, field: ComparedField, value: string): string {
  switch (field) {
    case 'criticality':
      return t(`criticality.${value}`, value)
    case 'scope':
    case 'exposure':
      return t(`assets.form.${field}.${value}`, value)
    case 'impactConfidentiality':
    case 'impactIntegrity':
    case 'impactAvailability':
      return value ? t(`assets.form.impact.${value}`, value) : t('criticality.none', 'Not rated')
    default:
      return value || t('assets.form.empty', 'empty')
  }
}
