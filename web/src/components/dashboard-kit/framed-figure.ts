import { cn } from '@/lib/utils'

/* The surface and the two 17 px, 3 px brackets; which corners and which colour
   are added below. */
const SURFACE =
  'relative rounded-md bg-card before:pointer-events-none before:absolute before:top-0 before:size-[17px] before:border-t-[3px] after:pointer-events-none after:absolute after:bottom-0 after:size-[17px] after:border-b-[3px]'

/**
 * The logo corners around one figure: a bracket at the top left and one at the
 * bottom right, shaped as in the app icon but in the
 * strong border colour (forced-colors mode draws them in the system colour),
 * on the card surface. Surface and brackets are rounded like the buttons
 * (`rounded-md`). Each figure beside a ring gets its own pair; the ring itself
 * stays unframed.
 * Decoration only: pseudo-elements, so names, focus order and screen readers
 * are the element's own.
 */
export const FRAMED_FIGURE = `${SURFACE} before:left-0 before:border-l-[3px] before:border-border-strong before:rounded-tl-md after:right-0 after:border-r-[3px] after:border-border-strong after:rounded-br-md`

const MIRRORED = `${SURFACE} before:right-0 before:border-r-[3px] before:rounded-tr-md after:left-0 after:border-l-[3px] after:rounded-bl-md`

/**
 * The frame of an overdue figure (Past SLA). While something is overdue the
 * brackets are mirrored (top right, bottom left), so it reads differently
 * without colour, and take the red of the number. With nothing overdue, or no
 * figure at all, it is the usual frame.
 */
export function framedOverdue(overdue: boolean): string {
  return overdue
    ? cn(MIRRORED, 'before:border-destructive after:border-destructive')
    : FRAMED_FIGURE
}
