'use client'

import type { ReactNode } from 'react'
import { useFitCount } from '@/hooks/use-fit-count'
import { cn } from '@/lib/utils'
import { MoreChip } from './more-chip'

export interface ChipLineItem {
  /** Unique within the line. */
  key: string
  /** The chip; it keeps to its own cap (`max-w-*`) and ends in an ellipsis. */
  node: ReactNode
  /** The value as text, for the "+N" list. */
  text: string
}

export interface ChipLineProps {
  items: ChipLineItem[]
  /** Values the row has beyond `items` (a server total): counted in "+N". */
  extra?: number
  /** What the values are ("names", "ports"), for the "+N" button's name. */
  label: string
  /** Values are identifiers: the "+N" list is in mono. */
  mono?: boolean
  className?: string
  'data-testid'?: string
}

const GAP = 4 // gap-1
const MORE = 40 // the "+N" chip, up to two digits

/**
 * A table cell's chips on ONE line: as many whole chips as the cell holds
 * (measured, `useFitCount`), then "+N", a button whose popover lists the
 * rest. The row keeps the table's row height and no chip is cut by the
 * cell's edge. Shared by every chip cell that has no richer fold of its own
 * (`LabelChips` and `SurfaceFactsLine` fold by the same rule).
 */
export function ChipLine({
  items,
  extra = 0,
  label,
  mono = true,
  className,
  'data-testid': testId,
}: ChipLineProps) {
  const { rowRef, fit } = useFitCount<HTMLDivElement>(
    items.map((i) => i.key),
    { gap: GAP, more: MORE, alwaysMore: extra > 0 }
  )
  const shown = items.slice(0, fit)
  const rest = items.slice(shown.length).map((i) => i.text)
  return (
    <div
      ref={rowRef}
      data-slot="chip-line"
      data-testid={testId}
      className={cn('flex w-full min-w-0 flex-nowrap items-center gap-1', className)}
    >
      {shown.map((i) => (
        <span key={i.key} data-fit-key={i.key} className="inline-flex min-w-0 shrink-0">
          {i.node}
        </span>
      ))}
      {rest.length + extra > 0 && (
        <span className="inline-flex shrink-0">
          <MoreChip label={label} values={rest} count={rest.length + extra} mono={mono} />
        </span>
      )}
    </div>
  )
}
