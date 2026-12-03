import type { ReactNode } from 'react'
import { cn } from '@/lib/utils'

export interface CellNameLineProps {
  /**
   * The value that names the row or the cell (a role name, a resource), with
   * its own ellipsis when it is text (`RowNameLink` or a `truncate` span).
   */
  name: ReactNode
  /** Small marks after the name (a "System" badge): always whole. */
  marks?: ReactNode
  /**
   * A muted note after the name and its marks (a description, a type): it
   * takes the room the column has over and ends in an ellipsis, its full text
   * in the title. Plain text only.
   */
  note?: string | null
  /** `auto` for a stored or untrusted note. */
  noteDir?: 'auto'
  className?: string
}

/**
 * A name, its marks and a muted note on ONE line of a table cell, so a list
 * row stays one line (decision D6, 2026-12-03: Roles, Audit log and Scan
 * profiles drew the description on a second line under the name). The note
 * gives way first (it shrinks to nothing before the name is cut), then the
 * name ends in its ellipsis; the marks never shrink.
 */
export function CellNameLine({ name, marks, note, noteDir, className }: CellNameLineProps) {
  return (
    <div
      data-slot="cell-name-line"
      className={cn('flex min-w-0 items-center gap-2 whitespace-nowrap', className)}
    >
      <span className="flex min-w-0 items-center">{name}</span>
      {marks ? <span className="flex shrink-0 items-center gap-1">{marks}</span> : null}
      {note ? (
        <span
          data-slot="cell-name-note"
          // Cut on purpose: the full note is the title.
          data-cut-tooltip=""
          title={note}
          dir={noteDir}
          // Grows into the room the name and marks leave (basis 0): it never
          // takes room from the name, so it is the first to give way.
          className="min-w-0 flex-[1_1_0%] truncate text-sm text-muted-foreground"
        >
          {note}
        </span>
      ) : null}
    </div>
  )
}
