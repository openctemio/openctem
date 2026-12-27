'use client'

import { useMemo } from 'react'
import { useTranslation } from '@/context/i18n-provider'
import { useAssetTypeRegistry } from '@/features/asset-types/api/use-asset-type-registry'
import { useBusinessUnits } from '@/features/business-units/api/use-business-units'
import { useOwnerNames } from '@/features/remediation-hub/api/use-owner-names'
import type { MultiSelectOption } from '@/features/shared/components/multi-select'
import {
  hasHiddenCondition,
  readSelection,
  type AssetSelectionDocument,
  type SelectionCondition,
  type SelectionField,
} from '../../lib/asset-selection'
import { buildFacetGroups } from '../../lib/inventory-facets'

const FACET_OF: Partial<Record<SelectionField, string>> = {
  criticality: 'criticalities',
  exposure: 'exposures',
  environment: 'environments',
}

/**
 * The words of a rule: field names, the values a field offers and the name of
 * each value. `enabled` false loads no names of owners and business units.
 */
export function useSelectionLabels(enabled = true) {
  const { t } = useTranslation()
  const { registry } = useAssetTypeRegistry()
  const { data: units } = useBusinessUnits(undefined, enabled)
  const owners = useOwnerNames(enabled)

  const options = useMemo(() => {
    const out: Partial<Record<SelectionField, MultiSelectOption[]>> = {
      type: (registry?.types ?? [])
        .filter((d) => !d.alias_of && d.type)
        .map((d) => ({ value: String(d.type), label: d.label ?? String(d.type) })),
      business_unit: (units?.data ?? []).map((u) => ({ value: u.id, label: u.name })),
      owner: [...owners.users, ...owners.groups].map((o) => ({ value: o.id, label: o.name })),
    }
    const facets = buildFacetGroups({}, t).flatMap((g) => g.facets)
    for (const [field, key] of Object.entries(FACET_OF)) {
      const facet = facets.find((f) => f.filterKey === key)
      if (facet?.kind !== 'multi') continue
      out[field as SelectionField] = (facet.values ?? []).map((v) => ({
        value: v,
        label: facet.labelFor?.(v) ?? v,
      }))
    }
    return out
  }, [registry, units, owners.users, owners.groups, t])

  return useMemo(() => {
    const field = (f: SelectionField) => t(`assets.selection.field.${f}`)
    const value = (f: SelectionField, v: string) => {
      const known = options[f]?.find((o) => o.value === v)?.label
      if (known) return known
      return f === 'owner' || f === 'business_unit' ? t('assets.selection.unknown') : v
    }
    const condition = (c: SelectionCondition) =>
      t('assets.selection.condition', undefined, {
        field: field(c.field),
        values: c.hidden
          ? t('assets.selection.namesHidden')
          : c.values.map((v) => value(c.field, v)).join(', '),
      })
    /** The rule as one line of text. */
    const summary = (doc: AssetSelectionDocument | null | undefined) => {
      const draft = readSelection(doc)
      if (!draft) {
        const shape = t('assets.selection.otherShape')
        return hasHiddenCondition(doc) ? `${shape}, ${t('assets.selection.namesHidden')}` : shape
      }
      const parts = draft.include.map(condition)
      if (draft.except.length > 0) {
        const except = draft.except.map(condition).join(', ')
        parts.push(t('assets.selection.exceptPart', undefined, { rule: except }))
      }
      return parts.join(', ')
    }
    return { options, field, value, summary }
  }, [options, t])
}
