/**
 * The logo corners around one figure: a bracket at the top left and one at the
 * bottom right, shaped as in the app icon but in the
 * strong border colour (forced-colors mode draws them in the system colour), on the card surface. Surface
 * and brackets are rounded like the buttons (`rounded-md`). Each
 * figure beside a ring gets its own pair; the ring itself stays unframed.
 * Decoration only: pseudo-elements, so names, focus order and screen readers
 * are the element's own.
 */
export const FRAMED_FIGURE =
  'relative rounded-md bg-card before:pointer-events-none before:absolute before:left-0 before:top-0 before:size-[17px] before:border-l-[3px] before:border-t-[3px] before:border-border-strong before:rounded-tl-md after:pointer-events-none after:absolute after:bottom-0 after:right-0 after:size-[17px] after:border-b-[3px] after:border-r-[3px] after:border-border-strong after:rounded-br-md'
