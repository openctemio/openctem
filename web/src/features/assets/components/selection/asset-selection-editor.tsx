'use client'

/**
 * Writes a rule that chooses assets: conditions that must all hold, and
 * exceptions that leave an asset out. One row per field; "Add" offers the
 * fields that have no row yet. Beside it, what the rule matches now. Any
 * form that takes such a rule uses this editor.
 */

import { useState } from 'react'
import { Plus, X } from 'lucide-react'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { MultiSelect } from '@/features/shared/components/multi-select'
import { useTranslation } from '@/context/i18n-provider'
import { useSearchQuery } from '@/hooks/use-search-query'
import { useAssetTags } from '../../hooks/use-asset-tags'
import { useTechnologyFacets } from '../../hooks/use-asset-technologies'
import {
  draftToSelection,
  EMPTY_SELECTION_DRAFT,
  EXCEPT_FIELDS,
  hasHiddenCondition,
  isSelectionDomain,
  isSelectionRange,
  SELECTION_FIELDS,
  selectionToDraft,
  type AssetSelectionDocument,
  type SelectionCondition,
  type SelectionDraft,
  type SelectionField,
} from '../../lib/asset-selection'
import { SelectionMatches } from './selection-matches'
import { useSelectionLabels } from './use-selection-labels'

interface AssetSelectionEditorProps {
  value: AssetSelectionDocument | null
  onChange: (next: AssetSelectionDocument | null) => void
}

export function AssetSelectionEditor({ value, onChange }: AssetSelectionEditorProps) {
  const { t } = useTranslation()
  // The rows on screen, empty ones too: a row without a value is not a condition yet.
  const [draft, setDraft] = useState<SelectionDraft | null>(() => selectionToDraft(value))
  const labels = useSelectionLabels()

  if (hasHiddenCondition(value)) {
    // The server lets this reader neither change nor replace the rule.
    return (
      <p className="text-sm" data-testid="selection-other-shape">
        {t('assets.selection.hiddenHelp')}
      </p>
    )
  }

  if (!draft) {
    return (
      <div className="space-y-3" data-testid="selection-other-shape">
        <p className="text-sm">{t('assets.selection.otherShapeHelp')}</p>
        <SelectionMatches selection={value} />
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => {
            setDraft(EMPTY_SELECTION_DRAFT)
            onChange(null)
          }}
        >
          {t('assets.selection.startOver')}
        </Button>
      </div>
    )
  }

  const update = (list: keyof SelectionDraft, conditions: SelectionCondition[]) => {
    const next = { ...draft, [list]: conditions }
    setDraft(next)
    onChange(draftToSelection(next))
  }
  const section = (
    list: keyof SelectionDraft,
    title: string,
    fields: readonly SelectionField[]
  ) => {
    const rows = draft[list]
    const left = fields.filter((f) => !rows.some((c) => c.field === f))
    return (
      <section className="space-y-2" aria-label={title} data-testid={`selection-${list}`}>
        <div className="flex items-center justify-between gap-2">
          <h3 className="text-dense font-medium">{title}</h3>
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                disabled={left.length === 0}
                aria-label={t('assets.selection.addTo', undefined, { list: title })}
              >
                <Plus className="me-1.5 h-4 w-4" aria-hidden />
                {t('assets.selection.add')}
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent>
              {left.map((f) => (
                <DropdownMenuItem
                  key={f}
                  onSelect={() => update(list, [...rows, { field: f, values: [] }])}
                >
                  {labels.field(f)}
                </DropdownMenuItem>
              ))}
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
        {rows.length === 0 && (
          <p className="text-xs text-muted-foreground">{t(`assets.selection.none.${list}`)}</p>
        )}
        {rows.map((c) => (
          <div
            key={c.field}
            className="space-y-1.5"
            role="group"
            aria-label={labels.field(c.field)}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs text-muted-foreground">{labels.field(c.field)}</span>
              <Button
                type="button"
                variant="ghost"
                size="icon-sm"
                aria-label={t('assets.selection.removeCondition', undefined, {
                  field: labels.field(c.field),
                })}
                onClick={() =>
                  update(
                    list,
                    rows.filter((x) => x.field !== c.field)
                  )
                }
              >
                <X className="h-4 w-4" aria-hidden />
              </Button>
            </div>
            <ConditionValues
              condition={c}
              labels={labels}
              onChange={(values) =>
                update(
                  list,
                  rows.map((x) => (x.field === c.field ? { ...x, values } : x))
                )
              }
            />
          </div>
        ))}
      </section>
    )
  }

  return (
    <div className="space-y-5" data-testid="selection-editor">
      {section('include', t('assets.selection.assets'), SELECTION_FIELDS)}
      {section('except', t('assets.selection.except'), EXCEPT_FIELDS)}
      <SelectionMatches selection={draftToSelection(draft)} />
    </div>
  )
}

function ConditionValues({
  condition,
  labels,
  onChange,
}: {
  condition: SelectionCondition
  labels: ReturnType<typeof useSelectionLabels>
  onChange: (values: string[]) => void
}) {
  const { t } = useTranslation()
  const { field, values } = condition
  const isTag = field === 'tag' || field === 'tag_all'
  const [text, setText] = useState('')
  const q = useSearchQuery(text).term || undefined
  const tags = useAssetTags(undefined, isTag, undefined, { q, includeSystem: true, limit: 100 })
  const tech = useTechnologyFacets(q, field === 'technology')
  const typed: Partial<Record<SelectionField, (v: string) => string | null>> = {
    tag: (v) => v,
    tag_all: (v) => v,
    domain: (v) => (isSelectionDomain(v.toLowerCase()) ? v.toLowerCase() : null),
    ip: (v) => (isSelectionRange(v) ? v : null),
  }
  const options = isTag
    ? [...new Set([...tags.tags, ...tags.systemTags])].map((v) => ({ value: v, label: v }))
    : field === 'technology'
      ? tech.facets.map((f) => ({ value: f.key, label: f.name }))
      : (labels.options[field] ?? [])
  const searched = isTag || field === 'technology'
  const typedOnly = field === 'domain' || field === 'ip'

  return (
    <MultiSelect
      options={options}
      value={values}
      onChange={onChange}
      onSearch={searched ? setText : undefined}
      customValue={typed[field]}
      loading={isTag ? tags.isLoading : field === 'technology' && tech.isLoading}
      placeholder={t(typedOnly ? `assets.selection.type.${field}` : 'assets.selection.choose')}
      searchPlaceholder={t(
        typedOnly ? `assets.selection.type.${field}` : 'assets.selection.search'
      )}
      emptyText={t(typedOnly ? `assets.selection.type.${field}` : 'assets.selection.nothing')}
      unknownLabel={(v) => labels.value(field, v)}
      customLabel={(v) => t('assets.selection.addValue', undefined, { value: v })}
      removeLabel={(l) => t('assets.selection.removeValue', undefined, { value: l })}
      selectedLabel={(n) => t('assets.selection.selected', undefined, { count: n })}
    />
  )
}
