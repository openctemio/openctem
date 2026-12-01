'use client'

import * as React from 'react'
import type { LucideIcon } from 'lucide-react'
import { Select, SelectContent, SelectItem, SelectTrigger } from '@/components/ui/select'
import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'
import { ToolbarSlot } from './toolbar-slot'

/**
 * A view control at the end of a list toolbar that picks one of a few values:
 * Group, Sort. One component, so every such control reads, sizes and opens
 * the same way (owner report 2026-12-01: the findings Group select stood
 * about 300 px wide for the one word "Group", its list as wide, and "Group"
 * did not say whether grouping was on).
 *
 * - The trigger says what is chosen: its icon, then "Group by: Severity", or
 *   the label alone ("Group by") while the `noneValue` is chosen, then the
 *   chevron.
 * - Its width is that of the widest text it can show ("Group by: Component"),
 *   between 6rem and 16rem, whatever is chosen: choosing a value never moves
 *   anything in the list header (the header-stability rule). Every text is
 *   laid out invisibly in one grid cell (`ToolbarSlot`, generated content:
 *   pure CSS, right on the first paint); a text past 16rem ends in an
 *   ellipsis, the whole text its title. The layout matrix's `controlDeadRoom`
 *   counts that reserved width as content.
 * - The list is the kit select list: as wide as its options (at least the
 *   trigger, at most 280 px), the kit's compact rows.
 * - Below `iconOnlyBelow` (a toolbar width) it is an icon square, like the
 *   other view controls (Views, Display).
 *
 * Values are passed through unchanged: the page keeps its URL parameter and
 * API values; only the words shown change.
 */
export interface ToolbarSelectOption<V extends string> {
  value: V
  label: string
}

export interface ToolbarSelectProps<V extends string> {
  /** What the control chooses, read before the value: "Group by". */
  label: string
  /** The leading icon (Layers for Group). */
  icon: LucideIcon
  value: V
  options: readonly ToolbarSelectOption<V>[]
  onValueChange: (value: V) => void
  /**
   * The value that means nothing is chosen ("No grouping"): the trigger then
   * reads the label alone ("Group by").
   */
  noneValue?: V
  /** The control's name ("Group findings"). */
  'aria-label': string
  /** Icon-only below this toolbar width (the view controls use `@5xl/toolbar`). */
  iconOnlyBelow?: '@2xl/toolbar' | '@5xl/toolbar'
  /** Placement only (`max-md:hidden`); never a width. */
  className?: string
  'data-testid'?: string
}

/** The text is hidden exactly while the trigger is drawn as an icon. */
const LABEL_HIDDEN = {
  '@2xl/toolbar': 'sr-only @2xl/toolbar:not-sr-only',
  '@5xl/toolbar': 'sr-only @5xl/toolbar:not-sr-only group-data-[fold=true]/toolbar:sr-only',
} as const

export function ToolbarSelect<V extends string>({
  label,
  icon: Icon,
  value,
  options,
  onValueChange,
  noneValue,
  'aria-label': ariaLabel,
  iconOnlyBelow,
  className,
  'data-testid': testId,
}: ToolbarSelectProps<V>) {
  const { t } = useTranslation()
  const say = (o: ToolbarSelectOption<V> | undefined) =>
    !o || (noneValue !== undefined && o.value === noneValue)
      ? label
      : t('common.toolbarSelect.value', '{label}: {value}', { label, value: o.label })
  const text = say(options.find((o) => o.value === value))
  // Every text the trigger can show: the widest sets its width.
  const texts = [label, ...options.map((o) => say(o))]
  return (
    <Select value={value} onValueChange={(v) => onValueChange(v as V)}>
      <SelectTrigger
        iconOnlyBelow={iconOnlyBelow}
        data-toolbar-select=""
        data-testid={testId}
        className={cn('max-w-64 min-w-24 gap-2', className)}
        aria-label={ariaLabel}
        // The value, in full, as the tooltip and the accessible description.
        title={text}
      >
        <Icon className="size-4 shrink-0 text-muted-foreground" aria-hidden />
        <span
          className={cn('flex min-w-0', iconOnlyBelow ? LABEL_HIDDEN[iconOnlyBelow] : undefined)}
        >
          <ToolbarSlot options={texts} title={text} className="w-full">
            {text}
          </ToolbarSlot>
        </span>
      </SelectTrigger>
      <SelectContent>
        {options.map((o) => (
          <SelectItem key={o.value} value={o.value}>
            {o.label}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  )
}
