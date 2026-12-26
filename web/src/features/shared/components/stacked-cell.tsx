import type { ReactNode } from 'react'
import { cn } from '@/lib/utils'
import { plainText } from './cell-text'
import { isBlankName, NameOrUntitled } from './name-or-untitled'

interface StackedCellProps {
  /** Bold top line (name, title, id…). */
  primary: ReactNode
  /** Muted second line (count, subtitle, code…). Hidden when nullish/empty. */
  secondary?: ReactNode
  /**
   * Hold each line to two lines (long values in narrow columns): a longer one
   * ends in an ellipsis with its full text as the title. A line that is not
   * plain text gets no title; in a name column the cell's own title holds it.
   */
  truncate?: boolean
  /**
   * Let the secondary line wrap onto a second line (then end in the
   * ellipsis) instead of being cut on its first: for a reason or a time that
   * must be read whole in a narrow column. The full text belongs in a title.
   * In a table row too, beside the primary: only for a row whose sentence must
   * be read without its tooltip, since that row gets higher than the others.
   */
  secondaryLines?: 1 | 2
  /**
   * Muted words shown when the primary line is blank, naming the kind of
   * record ("Untitled rule"). Default: "Untitled".
   */
  fallback?: string
  className?: string
}

/**
 * A cell's two facts: a bold primary and a muted secondary. Replaces the
 * `<div><div className="font-medium">…</div><div className="text-xs
 * text-muted-foreground">…</div></div>` block hand-rolled across most tables.
 *
 * In a DataTable row at the default (40 px) or compact (32 px) density the
 * secondary follows the primary on the same line, muted, and gives way first
 * (`STACKED_CELL_INLINE_CLASS` in data-table.tsx): two lines in a 40 px row
 * touched its edges (decision D6, every list row one line). At the
 * comfortable (52 px) density, in a phone card and outside a table the
 * secondary sits under the primary.
 */
export function StackedCell({
  primary,
  secondary,
  truncate,
  secondaryLines,
  fallback,
  className,
}: StackedCellProps) {
  const hasSecondary = secondary !== null && secondary !== undefined && secondary !== ''
  // A clamped line is cut on purpose only with its full text as the title.
  // With a second line under it the first line is one line too, so the pair
  // holds the table's row height (owner 2026-11-30: a name on two lines over
  // its type made a 59 px row among 40 px ones); alone it may take two.
  const clamp = (value: ReactNode, lines: 1 | 2) =>
    truncate
      ? {
          title: plainText(value),
          'data-cut-tooltip': plainText(value) !== undefined ? '' : undefined,
          // A link or button as the line ends in its own ellipsis: the
          // control's label is cut on purpose, never by the cell's edge.
          className:
            lines === 1
              ? 'truncate [&>*]:block [&>*]:max-w-full [&>*]:truncate'
              : 'line-clamp-2 break-words',
        }
      : { className: undefined }
  // A blank name never leaves an empty top line.
  const blank = isBlankName(primary)
  const top = clamp(blank ? undefined : primary, hasSecondary ? 1 : 2)
  const bottom = clamp(secondary, 2)
  return (
    <div data-slot="stacked-cell" className={cn('min-w-0', className)}>
      <div {...top} data-slot="stacked-cell-primary" className={cn('font-medium', top.className)}>
        {blank ? <NameOrUntitled name={null} fallback={fallback} /> : primary}
      </div>
      {hasSecondary && (
        <div
          {...bottom}
          data-slot="stacked-cell-secondary"
          className={cn(
            'text-xs text-muted-foreground',
            secondaryLines === 2
              ? // Over the one-line rules of a table cell (data-table.tsx).
                'line-clamp-2! break-words whitespace-normal! [&_*]:whitespace-normal! [&>*]:inline!'
              : secondaryLines === 1
                ? 'line-clamp-1'
                : bottom.className
          )}
        >
          {secondary}
        </div>
      )}
    </div>
  )
}
