import type { ReactNode } from 'react'
import { cn } from '@/lib/utils'

export interface NameAndChipsProps {
  /**
   * The row's name (a link, a `truncate` span, or a name over its subtitle),
   * with its own ellipsis when it is text.
   */
  name: ReactNode
  /**
   * What sits after the name: state chips, counts, a short hint ("accept the
   * terms to open"). Always whole; they share the name's line only while the
   * whole name fits beside them.
   */
  chips?: ReactNode
  /**
   * Hold the chips at the row's end (columns that line up from row to row),
   * on the name's line or on their own line under it.
   */
  chipsAtEnd?: boolean
  /** Align the chips with the name's first line (`start`) or its middle. */
  align?: 'start' | 'center'
  /** `data-slot` of the frame. Default "name-and-chips". */
  slot?: string
  /** `data-slot` of the name box. Default "name-and-chips-name". */
  nameSlot?: string
  /** `data-slot` of the chips box. Default "name-and-chips-chips". */
  chipsSlot?: string
  /** Classes for the name box (e.g. `*:max-w-none` for a two-line title). */
  nameClassName?: string
  className?: string
}

/**
 * A row's name with the chips or a hint that follow it, built outside
 * `DataTable` (a list of cards, a widget, a queue card) or inside a name
 * cell. The chips share the name's line while the whole name fits beside
 * them; a longer name takes the full width and the chips move under it
 * (flex-wrap with the name's own width as its basis). A name is never cut
 * to a few letters to leave room for a chip.
 */
export function NameAndChips({
  name,
  chips,
  chipsAtEnd = false,
  align = 'center',
  slot = 'name-and-chips',
  nameSlot = 'name-and-chips-name',
  chipsSlot = 'name-and-chips-chips',
  nameClassName,
  className,
}: NameAndChipsProps) {
  const hasChips = chips !== null && chips !== undefined && chips !== false && chips !== ''
  return (
    <div
      data-slot={slot}
      // `flex-wrap!`: a phone card's title holds its rows on one line
      // (`[&_.flex]:flex-nowrap`); this row exists to wrap, so it keeps it.
      className={cn(
        'flex min-w-0 flex-wrap! gap-x-2 gap-y-1',
        align === 'start' ? 'items-start' : 'items-center',
        className
      )}
    >
      {/* Basis auto: the name asks for its whole width first; it shrinks
          (and ends in its ellipsis) only past the frame's full width. */}
      <div data-slot={nameSlot} className={cn('min-w-0 flex-[1_1_auto]', nameClassName)}>
        {name}
      </div>
      {hasChips ? (
        <div
          data-slot={chipsSlot}
          className={cn(
            // Whole chips; on their own line they wrap at the frame's width.
            'flex max-w-full shrink-0 flex-wrap items-center gap-1.5',
            chipsAtEnd && 'ms-auto justify-end'
          )}
        >
          {chips}
        </div>
      ) : null}
    </div>
  )
}
