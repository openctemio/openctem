'use client'

import * as React from 'react'
import type { LucideIcon } from 'lucide-react'
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectLabel,
  SelectTrigger,
} from '@/components/ui/select'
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
 * - The trigger shows the value only, after the control's icon: "No
 *   grouping", "Severity", "Deadline". The values of one control are words of
 *   about one length, so the trigger keeps the width of the widest
 *   (`ToolbarSlot`: every value laid out invisibly in one grid cell, pure CSS,
 *   right on the first paint) with little room left at any value, and
 *   choosing one never moves anything in the list header (the
 *   header-stability rule). Between 6rem and 16rem; a longer value ends in an
 *   ellipsis, its whole text the title.
 * - What the control does ("Group by") is its accessible name with the value
 *   ("Group by: Severity"), its tooltip, and the heading of its list.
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
  /** What the control does: "Group by", "Sort by". Its name, tooltip and list heading. */
  label: string
  /** The leading icon (Layers for Group, ArrowUpDown for Sort). */
  icon: LucideIcon
  value: V
  options: readonly ToolbarSelectOption<V>[]
  onValueChange: (value: V) => void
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
  iconOnlyBelow,
  className,
  'data-testid': testId,
}: ToolbarSelectProps<V>) {
  const { t } = useTranslation()
  const shown = options.find((o) => o.value === value)?.label ?? ''
  // "Group by: Severity": the name, the tooltip.
  const name = shown
    ? t('common.toolbarSelect.value', '{label}: {value}', { label, value: shown })
    : label
  return (
    <Select value={value} onValueChange={(v) => onValueChange(v as V)}>
      <SelectTrigger
        iconOnlyBelow={iconOnlyBelow}
        data-toolbar-select=""
        data-testid={testId}
        className={cn(
          // A choice in a toolbar is a button: the button border, not a field's.
          'max-w-64 min-w-24 gap-2 border-button-border hover:bg-accent',
          className
        )}
        aria-label={name}
        title={name}
      >
        <Icon className="size-4 shrink-0 text-muted-foreground" aria-hidden />
        <span
          className={cn('flex min-w-0', iconOnlyBelow ? LABEL_HIDDEN[iconOnlyBelow] : undefined)}
        >
          {/* One width for every value: the widest sets it. */}
          <ToolbarSlot options={options.map((o) => o.label)} title={name} className="w-full">
            {shown}
          </ToolbarSlot>
        </span>
      </SelectTrigger>
      <SelectContent>
        <SelectGroup>
          <SelectLabel>{label}</SelectLabel>
          {options.map((o) => (
            <SelectItem key={o.value} value={o.value}>
              {o.label}
            </SelectItem>
          ))}
        </SelectGroup>
      </SelectContent>
    </Select>
  )
}
