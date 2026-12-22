'use client'

import { Fragment, useEffect, useMemo, useState } from 'react'
import {
  AlignLeft,
  ArrowLeft,
  ArrowLeftRight,
  GitBranch,
  Link2,
  Users,
  ArrowRight,
  Asterisk,
  Check,
  Calendar,
  Hash,
  List,
  Lock,
  ShieldCheck,
  Sparkles,
  Trash2,
  Type,
  User,
  Wand2,
  CircleDot,
} from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { cn } from '@/lib/utils'
import { useTranslation } from '@/context/i18n-provider'
import {
  allowedDirections,
  issuesByRow,
  newRowId,
  rowFor,
  shapeOf,
  fieldGroup,
  type FieldGroup,
  sortFieldsByState,
  templateSnippets,
} from '../lib/mapping-utils'
import { issueText } from '../lib/issue-text'
import { renderSample } from '../lib/template-sample'
import { SuggestionLine } from './suggestion-line'
import type {
  CatalogView,
  Direction,
  FieldMeta,
  FieldState,
  MappingRow,
  MappingSpec,
  ValidationIssue,
  SyncMode,
  Winner,
  SourceKind,
} from '../types/ticket-mapping.types'
import { TransformEditor } from './transform-editor'

interface Props {
  spec: MappingSpec
  onChange: (spec: MappingSpec) => void
  catalog: CatalogView
  fields: FieldMeta[]
  /** The state of every field, from the same check as `issues`. */
  fieldStates?: FieldState[]
  issues?: ValidationIssue[]
  readOnly: boolean
  /** Maps a field that needs the admin (its suggestion, else pick a source). */
  onMapField?: (fieldId: string) => void
  /** The admin picks the source of a field instead of the suggestion. */
  onPickField?: (fieldId: string) => void
  onSuggest?: () => void
  /** A field the admin chose to map (from the problems list): the next
   *  attribute picked on the left is connected to it. */
  targetFieldId?: string | null
  onTargetDone?: () => void
  /** A row to bring into view (just added). */
  focusRowId?: string | null
}

function FieldIcon({ field }: { field?: FieldMeta }) {
  const shape = shapeOf(field?.schema)
  const cls = 'h-3.5 w-3.5 shrink-0 text-muted-foreground'
  const custom = field?.schema?.custom ?? ''
  if (field?.schema?.type === 'array' && field.schema.items === 'user') {
    return <Users className={cls} aria-hidden />
  }
  if (custom.endsWith(':url') || custom === 'url') return <Link2 className={cls} aria-hidden />
  if (custom.endsWith(':textarea') || field?.id === 'description') {
    return <AlignLeft className={cls} aria-hidden />
  }
  if (field?.id === 'parent') return <GitBranch className={cls} aria-hidden />
  switch (shape) {
    case 'number':
      return <Hash className={cls} aria-hidden />
    case 'date':
      return <Calendar className={cls} aria-hidden />
    case 'user':
      return <User className={cls} aria-hidden />
    case 'labels':
    case 'options':
      return <List className={cls} aria-hidden />
    case 'option':
      return <CircleDot className={cls} aria-hidden />
  }
  return <Type className={cls} aria-hidden />
}

/** What covers a Jira field: its source, how it is set automatically, or a
 *  Map button when it needs the admin. It reads the server's field state,
 *  the same one the check uses. */
function FieldStateCell({
  state,
  readOnly,
  onMap,
  onAccept,
}: {
  state?: FieldState
  readOnly: boolean
  onMap?: () => void
  onAccept: () => void
}) {
  const { t } = useTranslation()
  if (!state || state.state === 'optional') return null
  if (state.state === 'needs_you' && state.suggestion) return null
  if (state.state === 'needs_you') {
    return onMap && !readOnly ? (
      <Button
        variant="outline"
        size="sm"

        onClick={onMap}
        aria-label={t('ticketMapping.fields.mapNamed', 'Map {name}', { name: state.name })}
      >
        {t('ticketMapping.fields.map', 'Map')}
      </Button>
    ) : (
      <Badge variant="destructive">{t('ticketMapping.fields.needsYou', 'Needs you')}</Badge>
    )
  }
  const titleAuto = state.state === 'auto' && state.auto === 'title'
  const canAccept = !readOnly && (!!state.suggested || titleAuto)
  let text = ''
  if (state.state === 'mapped') {
    text =
      state.source === 'template'
        ? `← ${t('ticketMapping.fields.fromTemplate', 'template')}`
        : state.source === 'const'
          ? `← ${t('ticketMapping.fields.fromConst', 'fixed value')}`
          : `← ${state.source ?? ''}`
  } else if (titleAuto) {
    text = `← ${t('ticketMapping.fields.autoTitle', 'title (automatic)')}`
  } else if (state.auto === 'tracker_default') {
    text = state.default
      ? t('ticketMapping.fields.autoDefaultNamed', 'Jira default: {value}', {
          value: state.default,
        })
      : t('ticketMapping.fields.autoDefault', 'Jira default')
  } else {
    text = t('ticketMapping.fields.autoSet', 'Set automatically')
  }
  return (
    <span className="flex min-w-0 items-center gap-1 text-xs text-muted-foreground">
      <span className="max-w-44 truncate" title={text}>
        {text}
      </span>
      {canAccept && (
        <Button variant="ghost" size="sm" onClick={onAccept}>
          <Check className="me-1 h-3 w-3" aria-hidden />
          {t('ticketMapping.fields.accept', 'Accept')}
        </Button>
      )}
    </span>
  )
}

const DIR_ICON: Record<Direction, typeof ArrowRight> = {
  out: ArrowRight,
  in: ArrowLeft,
  both: ArrowLeftRight,
}

/** The two-column field mapper: OpenCTEM attributes on the left, the
 *  destination's Jira fields on the right; pick one of each (or drag an
 *  attribute onto a field) to connect them, then set direction, transform,
 *  sync and conflict winner per row. */
export function FieldMapper({
  spec,
  onChange,
  catalog,
  fields,
  fieldStates,
  issues,
  readOnly,
  onMapField,
  onPickField,
  onSuggest,
  targetFieldId,
  onTargetDone,
  focusRowId,
}: Props) {
  const { t } = useTranslation()
  const [attrQuery, setAttrQuery] = useState('')
  const [fieldQuery, setFieldQuery] = useState('')
  const [pickedAttr, setPickedAttr] = useState<string | null>(null)
  const [editing, setEditing] = useState<MappingRow | null>(null)

  const attrs = catalog.attributes
  const attrByPath = useMemo(() => new Map(attrs.map((a) => [a.path, a])), [attrs])
  const fieldById = useMemo(() => new Map(fields.map((f) => [f.id, f])), [fields])
  const byRow = useMemo(() => issuesByRow(issues), [issues])
  const [fieldShow, setFieldShow] = useState<FieldGroup | 'all'>('all')
  const stateById = useMemo(
    () => new Map((fieldStates ?? []).map((s) => [s.field_id, s])),
    [fieldStates]
  )

  const shownAttrs = attrs.filter((a) => a.path.toLowerCase().includes(attrQuery.toLowerCase()))
  // Parent is a sub-task's link to its issue: listed only where Jira
  // requires it (a sub-task type), never as noise on other types.
  const listed = fields.filter((f) => f.id !== 'parent' || f.required)
  const groupCounts = useMemo(() => {
    const c: Record<FieldGroup, number> = { needs_you: 0, mapped: 0, worth_adding: 0, optional: 0 }
    for (const f of listed) c[fieldGroup(stateById.get(f.id))]++
    return c
  }, [listed, stateById])
  const shownFields = sortFieldsByState(
    listed.filter(
      (f) =>
        (fieldShow === 'all' || fieldGroup(stateById.get(f.id)) === fieldShow) &&
        (f.name.toLowerCase().includes(fieldQuery.toLowerCase()) ||
          f.id.toLowerCase().includes(fieldQuery.toLowerCase()))
    ),
    stateById
  )

  const targetField = targetFieldId ? fieldById.get(targetFieldId) : undefined

  useEffect(() => {
    if (!focusRowId) return
    document.getElementById(`tm-row-${focusRowId}`)?.scrollIntoView?.({ block: 'center' })
  }, [focusRowId])
  useEffect(() => {
    if (!targetFieldId) return
    document.getElementById('tm-target-field')?.scrollIntoView?.({ block: 'center' })
  }, [targetFieldId])

  const setRows = (rows: MappingRow[]) => onChange({ ...spec, fields: rows })
  // Any change to a suggested row is the admin's decision: it stops being a suggestion.
  const updateRow = (id: string, patch: Partial<MappingRow>) =>
    setRows(spec.fields.map((r) => (r.id === id ? { ...r, ...patch, suggested: false } : r)))
  const acceptRow = (id: string) =>
    setRows(spec.fields.map((x) => (x.id === id ? { ...x, suggested: false } : x)))
  // The title sent as summary when no row writes it, made an explicit row.
  const acceptTitle = (field: FieldMeta) => {
    const attr = attrByPath.get('finding.title') ?? attrByPath.get('task.title')
    if (attr) setRows([...spec.fields, rowFor(attr, field)])
  }

  const connect = (attrPath: string, field: FieldMeta) => {
    const attr = attrByPath.get(attrPath)
    if (!attr || readOnly) return
    setRows([...spec.fields, rowFor(attr, field)])
    setPickedAttr(null)
  }

  const addTemplateRow = (field?: FieldMeta) => {
    const f = field ?? fieldById.get('summary') ?? fields[0]
    if (!f) return
    setRows([
      ...spec.fields,
      {
        id: newRowId('tpl'),
        source: { kind: 'template', template: '' },
        target: { field_id: f.id, name: f.name, schema: f.schema },
        direction: 'out',
        sync: 'always',
        transform: {},
      },
    ])
  }

  return (
    <div className="grid min-w-0 grid-cols-[minmax(0,1fr)] gap-6">
      {/* The two columns */}
      <div className="grid gap-4 lg:grid-cols-2">
        <section aria-labelledby="tm-attrs" className="min-w-0 rounded-lg border">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b p-3">
            <h3 id="tm-attrs" className="text-sm font-semibold">
              {t('ticketMapping.fields.openctem', '{product} attributes')}
            </h3>
            <Input
              value={attrQuery}
              onChange={(e) => setAttrQuery(e.target.value)}
              placeholder={t('ticketMapping.common.search', 'Search')}
              aria-label={t('ticketMapping.fields.searchAttrs', 'Search attributes')}
              className="w-full sm:w-48"
            />
          </div>
          <ul
            className="max-h-80 overflow-y-auto p-2"
            role="listbox"
            aria-label={t('ticketMapping.fields.openctem', '{product} attributes')}
          >
            {shownAttrs.map((a) => (
              <li key={a.path}>
                <button
                  type="button"
                  role="option"
                  aria-selected={pickedAttr === a.path}
                  draggable={!readOnly}
                  onDragStart={(e) => e.dataTransfer.setData('text/x-openctem-attr', a.path)}
                  onClick={() => {
                    if (readOnly) return
                    if (targetField) {
                      connect(a.path, targetField)
                      onTargetDone?.()
                      return
                    }
                    setPickedAttr(pickedAttr === a.path ? null : a.path)
                  }}
                  className={cn(
                    'flex w-full items-center justify-between gap-2 rounded-md px-2 py-1.5 text-start text-sm hover:bg-muted',
                    pickedAttr === a.path && 'bg-primary/10 ring-1 ring-primary'
                  )}
                >
                  <span className="min-w-0 truncate font-mono text-xs">{a.path}</span>
                  <span className="flex shrink-0 items-center gap-1">
                    <Badge variant="outline">{t(`ticketMapping.attrType.${a.type}`, a.type)}</Badge>
                    {a.inbound !== 'never' && (
                      <Tooltip>
                        <TooltipTrigger asChild>
                          <span>
                            <ArrowLeftRight
                              className="h-3.5 w-3.5 text-muted-foreground"
                              aria-hidden
                            />
                            <span className="sr-only">
                              {t('ticketMapping.fields.canFlowIn', 'Can flow in')}
                            </span>
                          </span>
                        </TooltipTrigger>
                        <TooltipContent>
                          {t(`ticketMapping.inboundCap.${a.inbound}`, a.inbound)}
                        </TooltipContent>
                      </Tooltip>
                    )}
                  </span>
                </button>
              </li>
            ))}
          </ul>
        </section>

        <section aria-labelledby="tm-jira" className="min-w-0 rounded-lg border">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b p-3">
            <h3 id="tm-jira" className="text-sm font-semibold">
              {t('ticketMapping.fields.jira', 'Jira fields')}
            </h3>
            <div className="flex w-full flex-wrap items-center gap-2 sm:w-auto">
              <Select
                value={fieldShow}
                onValueChange={(v) => setFieldShow(v as FieldGroup | 'all')}
              >
                <SelectTrigger
                  className="w-full sm:w-fit"
                  aria-label={t('ticketMapping.fields.show', 'Show')}
                >
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">
                    {t('ticketMapping.fields.showAll', 'All fields ({n})', { n: listed.length })}
                  </SelectItem>
                  {(['needs_you', 'mapped', 'worth_adding', 'optional'] as const).map((g) => (
                    <SelectItem key={g} value={g}>
                      {t(`ticketMapping.group.${g}`, g)} ({groupCounts[g]})
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Input
                value={fieldQuery}
                onChange={(e) => setFieldQuery(e.target.value)}
                placeholder={t('ticketMapping.common.search', 'Search')}
                aria-label={t('ticketMapping.fields.searchFields', 'Search Jira fields')}
                className="w-full sm:w-48"
              />
            </div>
          </div>
          {pickedAttr && (
            <p className="border-b bg-primary/5 px-3 py-2 text-xs">
              {t('ticketMapping.fields.pickTarget', 'Pick the Jira field for {attr}', {
                attr: pickedAttr,
              })}
            </p>
          )}
          <ul className="max-h-80 overflow-y-auto p-2">
            {shownFields.map((f, idx) => {
              const st = stateById.get(f.id)
              const needsYou = st?.state === 'needs_you'
              const grp = fieldGroup(st)
              const header =
                fieldStates &&
                fieldStates.length > 0 &&
                (idx === 0 || fieldGroup(stateById.get(shownFields[idx - 1].id)) !== grp)
              // Needs you: always the suggestion; optional or a Jira default:
              // only a strong one ("worth adding").
              const sug =
                st?.suggestion &&
                (needsYou || grp === 'worth_adding' || st.auto === 'tracker_default')
                  ? st.suggestion
                  : undefined
              return (
                <Fragment key={f.id}>
                  {header && (
                    <li className="px-2 pb-1 pt-3 text-xs font-medium text-muted-foreground first:pt-1">
                      {t(`ticketMapping.group.${grp}`, grp)}
                    </li>
                  )}
                  <li
                    className={cn(
                      'group flex flex-wrap items-center justify-between gap-x-2 gap-y-1 rounded-md px-2 py-1 text-sm hover:bg-muted',
                      needsYou && 'bg-destructive/5'
                    )}
                    onDragOver={(e) => e.preventDefault()}
                    onDrop={(e) => {
                      const p = e.dataTransfer.getData('text/x-openctem-attr')
                      if (p) connect(p, f)
                    }}
                  >
                    <button
                      type="button"
                      disabled={readOnly}
                      onClick={() => pickedAttr && connect(pickedAttr, f)}
                      className={cn(
                        'flex min-w-0 flex-1 items-center gap-2 py-0.5 text-start',
                        pickedAttr && 'cursor-copy'
                      )}
                      title={f.id}
                    >
                      <FieldIcon field={f} />
                      <span className={cn('truncate', needsYou && 'text-destructive')}>
                        {st?.name || f.name}
                      </span>
                      {f.required && (
                        <Asterisk
                          className="h-3 w-3 shrink-0 text-muted-foreground"
                          aria-label={t('ticketMapping.fields.required', 'required')}
                        />
                      )}
                      <span className="hidden truncate font-mono text-xs text-muted-foreground opacity-0 transition-opacity group-hover:opacity-100 sm:inline">
                        {f.id}
                      </span>
                    </button>
                    <span className="flex shrink-0 items-center gap-1">
                      {(f.allowed_values?.length ?? 0) > 0 && (
                        <Tooltip>
                          <TooltipTrigger asChild>
                            <Badge variant="secondary">
                              {t('ticketMapping.fields.values', '{n} values', {
                                n: f.allowed_values?.length ?? 0,
                              })}
                            </Badge>
                          </TooltipTrigger>
                          <TooltipContent className="max-w-xs">
                            {(f.allowed_values ?? [])
                              .slice(0, 20)
                              .map((v) => v.name)
                              .join(', ')}
                          </TooltipContent>
                        </Tooltip>
                      )}
                      <FieldStateCell
                        state={st}
                        readOnly={readOnly}
                        onMap={onMapField ? () => onMapField(f.id) : undefined}
                        onAccept={() => {
                          if (st?.row_id) acceptRow(st.row_id)
                          else if (st?.auto === 'title') acceptTitle(f)
                        }}
                      />
                    </span>
                    {sug && (
                      <div className="w-full ps-6">
                        <SuggestionLine
                          suggestion={sug}
                          readOnly={readOnly}
                          onAccept={onMapField ? () => onMapField(f.id) : undefined}
                          onChange={onPickField ? () => onPickField(f.id) : undefined}
                        />
                      </div>
                    )}
                  </li>
                </Fragment>
              )
            })}
            {shownFields.length === 0 && (
              <li className="p-3 text-sm text-muted-foreground">
                {t('ticketMapping.fields.noFields', 'No fields (the Jira site could not be read).')}
              </li>
            )}
          </ul>
        </section>
      </div>

      {targetField && !readOnly && (
        <div
          id="tm-target-field"
          className="flex flex-wrap items-center gap-2 rounded-md border border-primary/40 bg-primary/5 p-3 text-sm"
          role="status"
        >
          <span className="min-w-0 flex-1">
            {t(
              'ticketMapping.fix.pickSource',
              'Map "{field}": pick a {product} attribute in the list above, or use a template.',
              { field: targetField.name }
            )}
          </span>
          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              addTemplateRow(targetField)
              onTargetDone?.()
            }}
          >
            <Wand2 className="me-1 h-4 w-4" aria-hidden />
            {t('ticketMapping.fields.addTemplate', 'Add a template')}
          </Button>
          <Button variant="ghost" size="sm" onClick={() => onTargetDone?.()}>
            {t('ticketMapping.common.cancel', 'Cancel')}
          </Button>
        </div>
      )}

      {/* The rows */}
      <section aria-labelledby="tm-rows">
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
          <h3 id="tm-rows" className="text-sm font-semibold">
            {t('ticketMapping.fields.rows', 'Mappings ({n})', { n: spec.fields.length })}
          </h3>
          {!readOnly && (
            <div className="flex flex-wrap gap-2">
              <Button
                variant="outline"
                size="sm"
                onClick={() => addTemplateRow()}
                title={t(
                  'ticketMapping.fields.addTemplateHint',
                  'Text with placeholders, for a field no single attribute fills'
                )}
              >
                <Wand2 className="me-1 h-4 w-4" aria-hidden />
                {t('ticketMapping.fields.addTemplate', 'Add a template')}
              </Button>
              {onSuggest && (
                <Button variant="outline" size="sm" onClick={onSuggest}>
                  <Sparkles className="me-1 h-4 w-4" aria-hidden />
                  {t('ticketMapping.fields.suggest', 'Suggest')}
                </Button>
              )}
            </div>
          )}
        </div>
        {spec.fields.length === 0 ? (
          <p className="rounded-md border border-dashed p-6 text-center text-sm text-muted-foreground">
            {t(
              'ticketMapping.fields.noRows',
              'Pick an attribute on the left and a Jira field on the right, or drag one onto the other.'
            )}
          </p>
        ) : (
          <ul className="grid gap-2">
            {spec.fields.map((r) => (
              <MappingRowCard
                key={r.id}
                row={r}
                catalog={catalog}
                fields={fields}
                issues={byRow.get(r.id)}
                readOnly={readOnly}
                onChange={(patch) => updateRow(r.id, patch)}
                onRemove={() => setRows(spec.fields.filter((x) => x.id !== r.id))}
                onEditTransform={() => setEditing(r)}
                onAccept={() => acceptRow(r.id)}
              />
            ))}
          </ul>
        )}
      </section>

      {editing && (
        <TransformEditor
          open
          onOpenChange={(o) => !o && setEditing(null)}
          row={editing}
          attr={editing.source.attr ? attrByPath.get(editing.source.attr) : undefined}
          field={fieldById.get(editing.target.field_id)}
          transformKinds={catalog.transform_kinds}
          onSave={(tr) => updateRow(editing.id, { transform: tr })}
        />
      )}
    </div>
  )
}

interface RowProps {
  row: MappingRow
  catalog: CatalogView
  fields: FieldMeta[]
  issues?: ValidationIssue[]
  readOnly: boolean
  onChange: (patch: Partial<MappingRow>) => void
  onRemove: () => void
  onEditTransform: () => void
  onAccept: () => void
}

function MappingRowCard({
  row,
  catalog,
  fields,
  issues,
  readOnly,
  onChange,
  onRemove,
  onEditTransform,
  onAccept,
}: RowProps) {
  const { t, locale } = useTranslation()
  const attr = row.source.attr
    ? catalog.attributes.find((a) => a.path === row.source.attr)
    : undefined
  const dirs = allowedDirections(row, attr)
  const field = fields.find((f) => f.id === row.target.field_id)
  const hasError = issues?.some((i) => i.severity === 'error')
  const sample =
    row.source.kind === 'template'
      ? renderSample(row.source.template ?? '', catalog.attributes, catalog.filters)
      : null

  const setSourceKind = (k: SourceKind) =>
    onChange({
      source:
        k === 'attr'
          ? { kind: 'attr', attr: catalog.attributes[0]?.path }
          : k === 'template'
            ? { kind: 'template', template: '' }
            : { kind: 'const', value: '' },
      direction: 'out',
    })

  return (
    <li
      id={`tm-row-${row.id}`}
      className={cn('rounded-lg border p-3', hasError && 'border-destructive')}
    >
      {row.suggested && (
        <div className="mb-2 flex flex-wrap items-center gap-2 text-xs">
          <Badge variant="secondary" className="gap-1">
            <Sparkles className="h-3 w-3" aria-hidden />
            {t('ticketMapping.fields.suggestedBadge', 'Suggested')}
          </Badge>
          <span className="text-muted-foreground">
            {t(
              'ticketMapping.fields.suggestedHint',
              'Filled in from the field name. Check it, then accept or change it.'
            )}
          </span>
          {!readOnly && (
            <Button variant="outline" size="sm" onClick={onAccept}>
              <Check className="me-1 h-3 w-3" aria-hidden />
              {t('ticketMapping.fields.accept', 'Accept')}
            </Button>
          )}
        </div>
      )}
      {/* The row is capped like a settings form from 1536 px, its frame
          included: on a wide screen the transform and remove buttons end the
          row beside the Jira field, never mid-way along a wider frame. Below
          1280 px the source takes a line of its own, so its selects keep the
          width of their values. */}
      <div className="grid items-center gap-2 md:grid-cols-[auto_minmax(0,1fr)_auto] xl:grid-cols-[minmax(0,1.3fr)_auto_minmax(0,1fr)_auto]">
        {/* Source */}
        <div className="flex min-w-0 gap-2 md:col-span-3 xl:col-span-1">
          <Select
            value={row.source.kind}
            onValueChange={(v) => setSourceKind(v as SourceKind)}
            disabled={readOnly}
          >
            <SelectTrigger
              className="shrink-0"
              aria-label={t('ticketMapping.fields.sourceKind', 'Source kind')}
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="attr">{t('ticketMapping.source.attr', 'Attribute')}</SelectItem>
              <SelectItem value="template">
                {t('ticketMapping.source.template', 'Template')}
              </SelectItem>
              <SelectItem value="const">{t('ticketMapping.source.const', 'Constant')}</SelectItem>
            </SelectContent>
          </Select>
          {row.source.kind === 'attr' && (
            <Select
              value={row.source.attr}
              onValueChange={(v) => onChange({ source: { kind: 'attr', attr: v } })}
              disabled={readOnly}
            >
              <SelectTrigger
                className="min-w-0 flex-1 font-mono"
                aria-label={t('ticketMapping.fields.attribute', 'Attribute')}
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {catalog.attributes.map((a) => (
                  <SelectItem key={a.path} value={a.path} className="font-mono text-xs">
                    {a.path}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          )}
          {row.source.kind === 'const' && (
            <Input
              value={row.source.value ?? ''}
              maxLength={1000}
              disabled={readOnly}
              aria-label={t('ticketMapping.source.const', 'Constant')}
              onChange={(e) => onChange({ source: { kind: 'const', value: e.target.value } })}
            />
          )}
          {row.source.kind === 'template' && (
            <span className="self-center text-xs text-muted-foreground">
              {t('ticketMapping.fields.templateBelow', 'template below')}
            </span>
          )}
        </div>

        {/* Direction */}
        <div
          className="flex shrink-0 items-center rounded-md border p-0.5"
          role="radiogroup"
          aria-label={t('ticketMapping.fields.direction', 'Direction')}
        >
          {(['out', 'in', 'both'] as Direction[]).map((d) => {
            const Icon = DIR_ICON[d]
            const allowed = dirs.includes(d)
            return (
              <Tooltip key={d}>
                <TooltipTrigger asChild>
                  <button
                    type="button"
                    role="radio"
                    aria-checked={row.direction === d}
                    aria-label={t(`ticketMapping.direction.${d}`, d)}
                    disabled={readOnly || !allowed}
                    onClick={() =>
                      onChange({
                        direction: d,
                        winner: d === 'both' ? (row.winner ?? 'openctem') : row.winner,
                      })
                    }
                    className={cn(
                      'rounded p-1.5 disabled:opacity-40',
                      row.direction === d ? 'bg-primary text-primary-foreground' : 'hover:bg-muted'
                    )}
                  >
                    {allowed ? (
                      <Icon className="h-4 w-4" aria-hidden />
                    ) : (
                      <Lock className="h-4 w-4" aria-hidden />
                    )}
                  </button>
                </TooltipTrigger>
                <TooltipContent>
                  {allowed
                    ? t(`ticketMapping.direction.${d}`, d)
                    : t(
                        'ticketMapping.direction.locked',
                        'This attribute is never changed from Jira'
                      )}
                </TooltipContent>
              </Tooltip>
            )
          })}
        </div>

        {/* Target */}
        <Select
          value={row.target.field_id}
          disabled={readOnly}
          onValueChange={(v) => {
            const f = fields.find((x) => x.id === v)
            if (f) onChange({ target: { field_id: f.id, name: f.name, schema: f.schema } })
          }}
        >
          <SelectTrigger
            className="min-w-0"
            aria-label={t('ticketMapping.fields.target', 'Jira field')}
          >
            <span className="flex min-w-0 items-center gap-2">
              <FieldIcon field={field} />
              <span
                data-cut-tooltip=""
                title={field?.name ?? row.target.name ?? row.target.field_id}
                className="min-w-0 truncate"
              >
                {field?.name ?? row.target.name ?? row.target.field_id}
              </span>
            </span>
          </SelectTrigger>
          <SelectContent>
            {fields.map((f) => (
              <SelectItem key={f.id} value={f.id}>
                {f.name}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        {/* Row actions */}
        <div className="flex shrink-0 items-center gap-1">
          <Button
            variant="outline"
            size="sm"
            onClick={onEditTransform}
            disabled={readOnly || row.source.kind === 'template'}
          >
            {t(
              `ticketMapping.transformKind.${row.transform?.kind || 'none'}`,
              row.transform?.kind || 'none'
            )}
          </Button>
          {!readOnly && (
            <Button
              variant="ghost"
              size="icon"
              aria-label={t('ticketMapping.common.remove', 'Remove')}
              onClick={onRemove}
            >
              <Trash2 className="h-4 w-4" aria-hidden />
            </Button>
          )}
        </div>
      </div>

      {row.source.kind === 'template' && (
        <div className="mt-2 grid gap-2">
          <Textarea
            value={row.source.template ?? ''}
            maxLength={4000}
            rows={row.target.field_id === 'description' ? 5 : 2}
            disabled={readOnly}
            className="font-mono text-xs"
            aria-label={t('ticketMapping.source.template', 'Template')}
            onChange={(e) => onChange({ source: { kind: 'template', template: e.target.value } })}
          />
          {!readOnly && (
            <div
              className="flex flex-wrap gap-1"
              aria-label={t('ticketMapping.fields.insert', 'Insert')}
            >
              {templateSnippets(catalog.attributes)
                .slice(0, 40)
                .map((s) => (
                  <button
                    key={s}
                    type="button"
                    className="rounded border px-1.5 py-0.5 font-mono text-xs hover:bg-muted"
                    onClick={() =>
                      onChange({
                        source: { kind: 'template', template: `${row.source.template ?? ''}${s}` },
                      })
                    }
                  >
                    {s.replace(/^\{\{ | \}\}$/g, '')}
                  </button>
                ))}
            </div>
          )}
          {sample && (
            <div className="rounded-md bg-muted/50 p-2 text-xs">
              <span className="font-medium">{t('ticketMapping.fields.sample', 'Sample')}: </span>
              <span className="whitespace-pre-wrap">{sample.text}</span>
              {sample.errors.length > 0 && (
                <p className="mt-1 text-destructive">
                  {t('ticketMapping.fields.unknownInTemplate', 'Unknown: {names}', {
                    names: sample.errors.join(', '),
                  })}
                </p>
              )}
            </div>
          )}
        </div>
      )}

      <div className="mt-2 flex flex-wrap items-center gap-2 text-xs">
        <Select
          value={row.sync ?? 'always'}
          onValueChange={(v) => onChange({ sync: v as SyncMode })}
          disabled={readOnly}
        >
          <SelectTrigger
            className="h-7 w-auto text-xs"
            aria-label={t('ticketMapping.fields.sync', 'When')}
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="create">
              {t('ticketMapping.sync.create', 'On create only')}
            </SelectItem>
            <SelectItem value="always">{t('ticketMapping.sync.always', 'Always')}</SelectItem>
            <SelectItem value="preserve_edits">
              {t('ticketMapping.sync.preserve_edits', 'Keep edits made in Jira')}
            </SelectItem>
          </SelectContent>
        </Select>
        {row.direction === 'both' && (
          <Select
            value={row.winner ?? 'openctem'}
            onValueChange={(v) => onChange({ winner: v as Winner })}
            disabled={readOnly}
          >
            <SelectTrigger
              className="h-7 w-auto text-xs"
              aria-label={t('ticketMapping.fields.winner', 'On conflict')}
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="openctem">
                {t('ticketMapping.winner.openctem', '{product} wins')}
              </SelectItem>
              <SelectItem value="tracker">
                {t('ticketMapping.winner.tracker', 'Jira wins')}
              </SelectItem>
              <SelectItem value="last_writer">
                {t('ticketMapping.winner.last_writer', 'Last change wins')}
              </SelectItem>
            </SelectContent>
          </Select>
        )}
        {attr && row.direction !== 'out' && attr.inbound === 'request' && (
          <Badge variant="secondary" className="gap-1">
            <Lock className="h-3 w-3" aria-hidden />
            {t(
              'ticketMapping.inboundCap.request',
              'A change from Jira becomes a request a person decides'
            )}
          </Badge>
        )}
        {(issues ?? [])
          // The badge above already says a row is suggested.
          .filter((i) => i.code !== 'suggested_row')
          .map((i, idx) => (
            <span
              key={idx}
              className={cn(
                'rounded px-1.5 py-0.5',
                // A border carries the state colour; the text keeps AA contrast.
                i.severity === 'error'
                  ? 'border border-destructive/50 text-destructive'
                  : i.severity === 'warning'
                    ? 'border border-warning/60 text-foreground'
                    : 'bg-muted text-muted-foreground'
              )}
            >
              {issueText(t, locale, i)}
            </span>
          ))}
      </div>
    </li>
  )
}

export function MappingSettingsBar({
  spec,
  onChange,
  readOnly,
}: {
  spec: MappingSpec
  onChange: (s: MappingSpec) => void
  readOnly: boolean
}) {
  const { t } = useTranslation()
  return (
    <div className="flex flex-wrap items-center gap-3 rounded-lg border p-3 text-sm">
      <label className="flex items-center gap-2">
        <span className="text-muted-foreground">
          {t('ticketMapping.settings.dataLevel', 'Data sent')}
        </span>
        <Select
          value={spec.minimization}
          onValueChange={(v) =>
            onChange({ ...spec, minimization: v as MappingSpec['minimization'] })
          }
          disabled={readOnly}
        >
          <SelectTrigger className="w-auto">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="title_only">
              {t('ticketMapping.minimization.title_only', 'Title only')}
            </SelectItem>
            <SelectItem value="summary">
              {t('ticketMapping.minimization.summary', 'Summary')}
            </SelectItem>
            <SelectItem value="full">{t('ticketMapping.minimization.full', 'Full')}</SelectItem>
          </SelectContent>
        </Select>
      </label>
      <label className="flex items-center gap-2">
        <Switch
          checked={spec.comments_out}
          disabled={readOnly}
          onCheckedChange={(v) => onChange({ ...spec, comments_out: v })}
        />
        {t('ticketMapping.settings.commentsOut', 'Post verification results as comments')}
      </label>
      <label className="flex items-center gap-2">
        <Switch
          checked={spec.comments_in}
          disabled={readOnly}
          onCheckedChange={(v) => onChange({ ...spec, comments_in: v })}
        />
        {t('ticketMapping.settings.commentsIn', 'Import Jira comments to the timeline')}
      </label>
      <span className="text-xs text-muted-foreground">
        <ShieldCheck className="me-1 inline h-3 w-3" aria-hidden />
        {t('ticketMapping.settings.redaction', 'Secrets are always removed after rendering.')}
      </span>
    </div>
  )
}
