'use client'

import type { ReactNode } from 'react'
import { cn } from '@/lib/utils'
import { useFitCount } from '@/hooks/use-fit-count'
import { MoreChip } from './more-chip'

/** Space between chips (gap-2): a chip with no frame is told apart by the space. */
const GAP = 8
/** The "+N" chip, up to two digits. */
const MORE_WIDTH = 40

export interface ChipListItem {
  /** Unique within the list. */
  key: string
  /** The chip, badge or pill itself. */
  node: ReactNode
  /** Its words: what "+N" lists when the chip does not fit. */
  text: string
}

export interface ChipListProps {
  items: ChipListItem[]
  /** What the items are ("signals", "roles"): the "+N" button's accessible name. */
  label: string
  className?: string
}

/**
 * THE chip list of a table cell (ui-style-contract "A chip is never cut"):
 * one line, as many WHOLE chips as the cell holds (measured, `useFitCount`),
 * then "+N", which opens the rest as a popover (click, tap or keyboard). A
 * chip is never drawn past the cell's edge or cut by it. The row reports the
 * width it needs for every chip (`data-fit-natural`), so a content-sized
 * column is as wide as the whole list. Every table cell that shows more than
 * one chip, badge or pill uses this (`chip-list-ratchet.test.ts`); LabelChips
 * is its labels variant (tag filter, "Add label").
 */
export function ChipList({ items, label, className }: ChipListProps) {
  const { rowRef, fit } = useFitCount<HTMLDivElement>(
    items.map((i) => i.key),
    { gap: GAP, more: MORE_WIDTH }
  )
  const shown = items.slice(0, fit)
  const rest = items.slice(shown.length)
  return (
    <div
      ref={rowRef}
      data-slot="chip-list"
      data-folded={rest.length > 0 ? rest.length : undefined}
      className={cn('flex w-full min-w-0 flex-nowrap items-center gap-2', className)}
    >
      {shown.map((i) => (
        <span key={i.key} data-fit-key={i.key} className="inline-flex shrink-0">
          {i.node}
        </span>
      ))}
      {rest.length > 0 && (
        <span className="inline-flex shrink-0">
          <MoreChip label={label} values={rest.map((i) => i.text)} mono={false} />
        </span>
      )}
    </div>
  )
}
