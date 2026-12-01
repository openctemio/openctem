'use client'

import { useId, useState, type FormEvent } from 'react'
import { Loader2, Plus, Tag as TagIcon } from 'lucide-react'
import { Tag } from '@/components/ui/tag'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'
import { defaultT, type TFn } from '../../lib/default-t'
import { MoreChip } from './more-chip'
import { FactChip } from './fact-chip'
import { EmptyCell } from '@/features/shared/components/empty-cell'
import { useFitCount } from '@/hooks/use-fit-count'

/**
 * The tag (label) limits, the same as the API's (`asset.MaxTagsPerAsset`,
 * `MaxTagLength`; owner decision D5): 50 tags of at most 50 characters.
 */
export const MAX_TAGS_PER_ASSET = 50
export const MAX_TAG_LENGTH = 50

/** Why a new label cannot be added, or null when it can. */
export function labelError(existing: string[], raw: string, t: TFn = defaultT): string | null {
  const label = raw.trim()
  if (!label) return t('assets.labels.enter', 'Enter a label')
  if (label.length > MAX_TAG_LENGTH)
    return t('assets.labels.tooLong', 'A label is at most {max} characters', {
      max: MAX_TAG_LENGTH,
    })
  if (existing.includes(label))
    return t('assets.labels.duplicate', 'The asset already has this label')
  if (existing.length >= MAX_TAGS_PER_ASSET)
    return t('assets.labels.tooMany', 'An asset can have at most {max} labels', {
      max: MAX_TAGS_PER_ASSET,
    })
  return null
}

export interface LabelChipsProps {
  labels: string[]
  /**
   * Saves the full new label list. When absent (no `assets:write`, or the
   * list cannot save) there is no "Add label" button.
   */
  onSave?: (labels: string[]) => Promise<unknown>
  className?: string
  /**
   * Clicking a chip toggles that label in the list's tag filter. When
   * absent the chips are plain text.
   */
  onLabelClick?: (label: string) => void
  /** Labels the list is filtered by (their chips show as active). */
  activeLabels?: string[]
}

/** Space between chips (gap-1). */
const LABEL_GAP = 4
/** The "+N" chip, up to two digits. */
const LABEL_MORE_WIDTH = 40
/** The "Add label" icon button (24 px) and the gap before it. */
const LABEL_ADD_WIDTH = 24 + LABEL_GAP
/** The widest a label chip gets; a longer label ends in an ellipsis. */
export const LABEL_CHIP_MAX = 'max-w-40'
/**
 * The least of a label the first chip shows, cut, beside "+N": "+N" alone
 * only when not even this much of one label fits.
 */
export const LABEL_MIN_FIRST = 48
/** The first chip may shrink to its ellipsis (its chip shrinks with it). */
const FIRST_SHRINKS = 'min-w-0 shrink [&>*]:min-w-0! [&>*]:shrink!'

/**
 * A row's labels on ONE line at the table's row height: as many whole chips
 * as the cell holds (measured, `useFitCount`; where not even one fits whole,
 * the first label cut to its ellipsis, "+N" alone only under 48 px of it),
 * each at most 160 px with an
 * ellipsis and its full text in the tooltip and the accessible name, then
 * "+N", which opens the other labels. With write access a compact "Add
 * label" icon button follows the chips: always shown on a touch screen, on
 * row hover or keyboard focus elsewhere; its room is always kept, so nothing
 * moves when it appears. Labels are the asset's tags.
 */
export function LabelChips({
  labels,
  onSave,
  className,
  onLabelClick,
  activeLabels,
}: LabelChipsProps) {
  const { t } = useTranslation()
  const { rowRef, fit } = useFitCount<HTMLDivElement>(labels, {
    gap: LABEL_GAP,
    more: LABEL_MORE_WIDTH,
    reserve: onSave ? LABEL_ADD_WIDTH : 0,
    minFirst: LABEL_MIN_FIRST,
  })
  const shown = labels.slice(0, fit)
  const rest = labels.slice(shown.length)
  return (
    <div
      ref={rowRef}
      data-slot="label-chips"
      data-folded={rest.length > 0 ? rest.length : undefined}
      className={cn('flex w-full min-w-0 flex-nowrap items-center gap-1', className)}
    >
      {labels.length === 0 && !onSave && <EmptyCell />}
      {shown.map((l, i) => {
        // Only a folded row (or a lone label) cuts its first chip: while every
        // chip is drawn to be measured, a shrinking first chip collapsed to
        // 0 px, was never measured, and the row never folded.
        const shrink =
          i === 0 && (rest.length > 0 || labels.length === 1) ? FIRST_SHRINKS : 'shrink-0'
        const active = activeLabels?.includes(l) ?? false
        const chip = active ? (
          <FactChip tone="info" className={LABEL_CHIP_MAX} title={l}>
            <TagIcon aria-hidden="true" />
            <span className="min-w-0 truncate">{l}</span>
          </FactChip>
        ) : (
          <Tag icon={TagIcon} label={l} title={onLabelClick ? '' : l} className={LABEL_CHIP_MAX} />
        )
        if (!onLabelClick)
          return (
            <span key={l} data-fit-key={l} className={cn('inline-flex', shrink, LABEL_CHIP_MAX)}>
              {chip}
            </span>
          )
        const name = active
          ? t('assets.tagFilter.chipRemove', 'Remove "{tag}" from the filter', { tag: l })
          : t('assets.tagFilter.chipAdd', 'Filter the list by "{tag}"', { tag: l })
        return (
          <button
            key={l}
            type="button"
            data-fit-key={l}
            aria-pressed={active}
            aria-label={name}
            title={name}
            onClick={(e) => {
              // The row opens the detail sheet on click; a chip only filters.
              e.stopPropagation()
              onLabelClick(l)
            }}
            className={cn(
              'inline-flex rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring [&>[data-slot=fact-chip]]:hover:bg-accent [&>[data-slot=tag]]:hover:bg-accent',
              shrink,
              LABEL_CHIP_MAX
            )}
          >
            {chip}
          </button>
        )
      })}
      {rest.length > 0 && (
        <span className="inline-flex shrink-0">
          <MoreChip label={t('assets.facts.labels', 'labels')} values={rest} mono={false} />
        </span>
      )}
      {onSave && <AddLabelButton labels={labels} onSave={onSave} />}
    </div>
  )
}

function AddLabelButton({
  labels,
  onSave,
}: {
  labels: string[]
  onSave: (labels: string[]) => Promise<unknown>
}) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const [value, setValue] = useState('')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const inputId = useId()
  const errorId = `${inputId}-error`

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    e.stopPropagation()
    const problem = labelError(labels, value, t)
    if (problem) {
      setError(problem)
      return
    }
    setSaving(true)
    try {
      await onSave([...labels, value.trim()])
      setValue('')
      setError(null)
      setOpen(false)
    } catch {
      // The caller reports the failure (toast); keep the popover open.
    } finally {
      setSaving(false)
    }
  }

  return (
    <Popover
      open={open}
      onOpenChange={(o) => {
        setOpen(o)
        if (!o) setError(null)
      }}
    >
      <PopoverTrigger asChild>
        <button
          type="button"
          data-slot="add-label"
          aria-label={t('assets.labels.add', 'Add label')}
          title={t('assets.labels.add', 'Add label')}
          onClick={(e) => e.stopPropagation()}
          className={cn(
            'inline-flex size-6 shrink-0 items-center justify-center rounded-md border border-dashed border-border text-muted-foreground hover:bg-accent hover:text-accent-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
            // Shown on row hover or keyboard focus, always on a touch screen
            // and while its popover is open; its room is kept either way.
            'opacity-0 focus-visible:opacity-100 data-[state=open]:opacity-100 pointer-coarse:opacity-100 [tr:focus-within_&]:opacity-100 [tr:hover_&]:opacity-100'
          )}
        >
          <Plus aria-hidden="true" className="size-3.5" />
        </button>
      </PopoverTrigger>
      <PopoverContent
        className="w-64 p-3"
        typingSurface="single-field"
        onClick={(e) => e.stopPropagation()}
      >
        <form onSubmit={submit} className="space-y-2">
          <label htmlFor={inputId} className="text-sm font-medium">
            {t('assets.labels.add', 'Add label')}
          </label>
          <Input
            id={inputId}
            autoFocus
            value={value}
            maxLength={MAX_TAG_LENGTH}
            placeholder={t('assets.labels.placeholder', 'e.g. marketing-site')}
            aria-invalid={!!error}
            aria-describedby={error ? errorId : undefined}
            onChange={(e) => {
              setValue(e.target.value)
              setError(null)
            }}
            onKeyDown={(e) => e.stopPropagation()}
          />
          {error && (
            <p id={errorId} role="alert" className="text-xs text-destructive">
              {error}
            </p>
          )}
          <div className="flex justify-end">
            <Button type="submit" size="sm" className="h-7" disabled={saving}>
              {saving && <Loader2 className="me-1 h-3.5 w-3.5 animate-spin" />}
              {t('assets.labels.addShort', 'Add')}
            </Button>
          </div>
        </form>
      </PopoverContent>
    </Popover>
  )
}
