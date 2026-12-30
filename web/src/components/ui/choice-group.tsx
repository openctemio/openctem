'use client'

/**
 * A short, single choice among two to four options: compact segments in one
 * row (stacked on a phone), the chosen option's hint on one line below
 * instead of a paragraph per option. A radio group for assistive technology
 * (arrow keys move the choice). A disabled option's reason is shown under
 * the group and as its title.
 *
 * A label is never cut and never drawn over its neighbour: when the widest
 * label does not fit its equal share of the row (a long label, a narrow
 * dialog, a longer translation), the segments stack, one full-width row per
 * option, as on a phone. Keep labels to a few plain words and put the detail
 * in the hint.
 */

import * as React from 'react'
import * as RadioGroupPrimitive from '@radix-ui/react-radio-group'

import { cn } from '@/lib/utils'

export interface ChoiceOption<V extends string> {
  value: V
  label: string
  /** One line on what the option does, shown under the group when chosen. */
  hint?: string
  disabled?: boolean
  /** Why the option is disabled (title and screen-reader description). */
  disabledReason?: string
}

interface ChoiceGroupProps<V extends string> {
  /** The group's accessible name (a visible label is the caller's). */
  label: string
  value: V
  options: readonly ChoiceOption<V>[]
  onValueChange: (value: V) => void
  className?: string
  'data-testid'?: string
}

/** The track's border and padding (1 + 2 px a side) and the gap between segments (2 px). */
const TRACK_INSET = 6
const SEGMENT_GAP = 2

/**
 * True when the widest label, on one line with its segment padding, is wider
 * than one equal share of the row. `measures` are the hidden one-line copies
 * of the labels; `width` is the group's width.
 */
export function choiceLabelsOverflow(measures: readonly number[], width: number): boolean {
  if (!measures.length || width <= 0) return false
  const share = (width - TRACK_INSET - SEGMENT_GAP * (measures.length - 1)) / measures.length
  return Math.max(...measures) > share
}

/**
 * Stacks the segments while any label would not fit its share of the row.
 * Measured on hidden one-line copies, so the answer does not depend on the
 * layout it picks (no flip-flop), and again whenever the group or a label
 * changes size (a resize, the web font arriving, a new language).
 */
function useStacked(root: React.RefObject<HTMLDivElement | null>, labels: string) {
  const [stacked, setStacked] = React.useState(false)
  React.useLayoutEffect(() => {
    const el = root.current
    if (!el) return
    const measure = () => {
      const copies = Array.from(
        el.querySelectorAll<HTMLElement>('[data-slot="choice-measure"] > span')
      ).map((s) => s.getBoundingClientRect().width)
      setStacked(choiceLabelsOverflow(copies, el.getBoundingClientRect().width))
    }
    measure()
    if (typeof ResizeObserver === 'undefined') return
    const ro = new ResizeObserver(measure)
    ro.observe(el)
    el.querySelectorAll('[data-slot="choice-measure"] > span').forEach((s) => ro.observe(s))
    return () => ro.disconnect()
  }, [root, labels])
  return stacked
}

export function ChoiceGroup<V extends string>({
  label,
  value,
  options,
  onValueChange,
  className,
  'data-testid': testId,
}: ChoiceGroupProps<V>) {
  const id = React.useId()
  const rootRef = React.useRef<HTMLDivElement>(null)
  const stacked = useStacked(rootRef, options.map((o) => o.label).join('\n'))
  const chosen = options.find((o) => o.value === value)
  const note = options.find((o) => o.disabled && o.disabledReason)
  return (
    <div
      ref={rootRef}
      className={cn('relative min-w-0 space-y-1.5', className)}
      data-testid={testId}
      data-slot="choice-group"
      data-stacked={stacked ? 'true' : undefined}
    >
      <RadioGroupPrimitive.Root
        value={value}
        onValueChange={(v) => onValueChange(v as V)}
        aria-label={label}
        aria-describedby={chosen?.hint ? `${id}-hint` : undefined}
        className={cn(
          'grid min-w-0 gap-0.5 rounded-lg border bg-muted p-0.5',
          // One row from `sm` while every label fits its equal share.
          !stacked && 'sm:auto-cols-fr sm:grid-flow-col'
        )}
      >
        {options.map((o) => (
          <RadioGroupPrimitive.Item
            key={o.value}
            value={o.value}
            disabled={o.disabled}
            title={o.disabled ? o.disabledReason : o.hint}
            aria-describedby={o.disabled && o.disabledReason ? `${id}-why` : undefined}
            data-slot="choice-segment"
            className={cn(
              // w-full: a segment fills its column whatever margins it is given
              // (auto side margins from a global text rule once shrank it to its
              // one-line label, which then grew past the column over the next one).
              // Stacked rows (a phone, or labels too long for one row) are 36
              // px high and wrap a label that is longer than the row.
              'min-h-9 w-full min-w-0 rounded-md border border-transparent px-3 py-1 text-center text-dense font-medium text-balance break-words text-muted-foreground transition-colors outline-none',
              // One line in a 32 track from `sm` (26 px segments).
              !stacked && 'sm:h-control-seg sm:min-h-0 sm:truncate sm:py-0',
              'hover:text-foreground focus-visible:ring-[3px] focus-visible:ring-ring/50',
              'data-[state=checked]:border-input data-[state=checked]:bg-card data-[state=checked]:text-foreground',
              'disabled:cursor-not-allowed disabled:opacity-50 disabled:hover:text-muted-foreground'
            )}
          >
            {o.label}
          </RadioGroupPrimitive.Item>
        ))}
      </RadioGroupPrimitive.Root>
      {/* One-line copies of the labels, at the segments' type and padding: what
          each needs in a row. Drawn from an attribute, so the copy is no text
          node (a text search or a screen reader finds each label once). */}
      <div
        aria-hidden
        data-slot="choice-measure"
        className="pointer-events-none invisible absolute top-0 left-0 flex size-0 overflow-hidden whitespace-nowrap"
      >
        {options.map((o) => (
          <span
            key={o.value}
            data-label={o.label}
            className="shrink-0 px-3 text-dense font-medium before:content-[attr(data-label)]"
          />
        ))}
      </div>
      {chosen?.hint && (
        <p id={`${id}-hint`} className="text-cap text-muted-foreground" aria-live="polite">
          {chosen.hint}
        </p>
      )}
      {note && (
        <p id={`${id}-why`} className="text-cap text-muted-foreground">
          {note.disabledReason}
        </p>
      )}
    </div>
  )
}
