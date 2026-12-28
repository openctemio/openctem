'use client'

/**
 * The properties of a record: label and value rows, in groups.
 *
 *   <PropertyList label="Properties">
 *     <PropertyGroup>
 *       <PropertyRow label="Status"><StatusSelect … /></PropertyRow>
 *       <PropertyRow label="Severity">…</PropertyRow>
 *     </PropertyGroup>
 *     <PropertyGroup caption="People">…</PropertyGroup>
 *     <PropertyFold label="Asset, dates and more">
 *       <PropertyGroup>…</PropertyGroup>
 *     </PropertyFold>
 *   </PropertyList>
 *
 * No card: groups are separated by a rule. The list follows the width it is
 * given (a container query): one column in a rail, two columns when it sits
 * under the header on a narrower page. From 768 px the label and the value
 * stay side by side in two columns; a long value or several values (tags, a
 * list of owners) wrap inside the value column, left-aligned, never under the
 * label. Below 768 px every row is a 44 px
 * line with the value at the end (also with a 36 px control in it); a value
 * that does not fit there on one line stands under its label, from the left.
 * A `PropertyFold` keeps the long tail one tap away; from 768 px a fold is
 * always open.
 *
 * Each group is a `dl` of `dt` / `dd` pairs. A row whose value is empty
 * renders nothing, so a caller never guards a row twice. A row always shows
 * its value: an identifier is an `IdValue` (the value and a copy button),
 * never a lone "Copy" action in the value slot.
 */

import * as React from 'react'
import { ChevronDown } from 'lucide-react'

import { cn } from '@/lib/utils'

export interface PropertyListProps {
  /** Accessible name of the whole list, e.g. "Properties". */
  label: string
  children: React.ReactNode
  className?: string
}

export function PropertyList({ label, children, className }: PropertyListProps) {
  return (
    <div
      role="group"
      aria-label={label}
      data-slot="property-list"
      className={cn(
        '@container/props flex min-w-0 flex-col',
        // The first group carries no rule; a group inside a fold keeps its own.
        '[&>[data-slot=property-group]:first-child]:border-t-0 [&>[data-slot=property-group]:first-child]:pt-0',
        className
      )}
    >
      {children}
    </div>
  )
}

export interface PropertyGroupProps {
  /** A short caption above the rows ("People"). */
  caption?: string
  children: React.ReactNode
  className?: string
}

export function PropertyGroup({ caption, children, className }: PropertyGroupProps) {
  const captionId = React.useId()
  return (
    <div
      data-slot="property-group"
      // A captioned group is a named group of its own ("People").
      role={caption ? 'group' : undefined}
      aria-labelledby={caption ? captionId : undefined}
      className={cn(
        'min-w-0 border-t border-border-subtle py-3',
        'max-md:border-t-0 max-md:py-0',
        className
      )}
    >
      {caption && (
        <p
          id={captionId}
          data-slot="property-caption"
          className="mb-1 text-cap-m text-muted-foreground max-md:mt-3 max-md:mb-0"
        >
          {caption}
        </p>
      )}
      <PropertyRows>{children}</PropertyRows>
    </div>
  )
}

export interface PropertyRowsProps {
  children: React.ReactNode
  /** `auto`: two columns of rows once the list is 42rem wide; `one`: always one. */
  columns?: 'auto' | 'one'
  className?: string
}

/**
 * The `dl` of `PropertyRow`s, without a group's rule or caption: for label
 * and value rows inside a section of a page (`DetailField`, `KeyValueList`
 * there). Carries its own width container, so it works outside a
 * `PropertyList` too.
 */
export function PropertyRows({ children, columns = 'auto', className }: PropertyRowsProps) {
  return (
    <div data-slot="property-rows" className={cn('@container/props min-w-0', className)}>
      <dl
        className={cn(
          'grid min-w-0 gap-x-8 gap-y-1 max-md:gap-y-0',
          columns === 'auto' && '@2xl/props:grid-cols-2'
        )}
      >
        {children}
      </dl>
    </div>
  )
}

export interface PropertyRowProps {
  label: React.ReactNode
  /** The value: text, a link, chips or a control. Empty renders no row. */
  children?: React.ReactNode
  /** A value of several lines (a list of owners): more air above and below on a phone. */
  top?: boolean
  /**
   * The value is one name that ends in an ellipsis when it is long: on a phone
   * it stays on its label's line and takes what is left of it.
   */
  cut?: boolean
  /** Both columns of a two-column list (a long text, a list). */
  full?: boolean
  className?: string
}

/**
 * Marks a row whose value stands under its label (phone: the row wraps when
 * the value does not fit beside it), so the value reads from the left there.
 * Only the alignment follows the mark, never a width, so it cannot flip back.
 */
function useValueUnder(ref: React.RefObject<HTMLDivElement | null>, shown: boolean) {
  React.useLayoutEffect(() => {
    const row = ref.current
    const [label, value] = row ? Array.from(row.children) : []
    if (!row || !label || !value) return
    const measure = () => {
      const l = label.getBoundingClientRect()
      const v = value.getBoundingClientRect()
      row.toggleAttribute('data-under', l.height > 0 && v.top >= l.bottom - 1)
    }
    measure()
    if (typeof ResizeObserver !== 'function') return
    const observer = new ResizeObserver(measure)
    observer.observe(row)
    observer.observe(value)
    return () => observer.disconnect()
  }, [ref, shown])
}

export function PropertyRow({ label, children, top, cut, full, className }: PropertyRowProps) {
  const ref = React.useRef<HTMLDivElement>(null)
  const shown = !(
    children === null ||
    children === undefined ||
    children === false ||
    children === ''
  )
  useValueUnder(ref, shown)
  if (!shown) return null
  return (
    <div
      ref={ref}
      data-slot="property-row"
      className={cn(
        'group/row',
        // From 768 px two columns: the label in 6.75rem, the value in the
        // rest. A wide value (an e-mail beside its avatar, tags, a long name)
        // wraps inside its own column, so every value starts at the same x
        // and no label ends up alone above its value.
        'min-h-control min-w-0 gap-x-3 md:grid md:grid-cols-[6.75rem_minmax(0,1fr)]',
        // The label stands on the first line of its value, whatever the value
        // is (a control, text, several lines); one line stays centred in the
        // row's minimum height.
        'md:content-center md:items-baseline',
        // Phone: a full-width 44 px line, the value at the end. The padding is
        // small enough that a 36 px control keeps the line at 44 px (2 + 36 +
        // 2 + the 1 px rule, then the minimum); a value of several lines
        // (`top`) keeps more air above and below. The row wraps: a value too
        // wide for the rest of the line goes under the label.
        'max-md:flex max-md:min-h-touch-target max-md:flex-wrap max-md:content-center max-md:items-center max-md:border-b max-md:border-border-subtle',
        top ? 'max-md:py-1.5' : 'max-md:py-0.5 max-md:data-under:py-1.5',
        // The rule stands between rows: none after the last row of a section,
        // whose own rule follows, nor at the bottom edge of a card.
        'max-md:in-[:is(:not([data-slot=property-group]),:last-child)>[data-slot=property-rows]]:last:border-b-0',
        // A value of several lines at the bottom of a card keeps the card's air.
        'max-md:in-[[data-slot=property-group]:last-child]:last:data-under:pb-3',
        full && '@2xl/props:col-span-2',
        className
      )}
    >
      <dt className="max-w-full text-dense text-muted-foreground">{label}</dt>
      <dd
        className={cn(
          'min-w-0 text-dense break-words max-md:flex max-md:flex-col max-md:items-end max-md:text-end max-md:group-data-under/row:items-start max-md:group-data-under/row:text-start',
          // Under its label only when less than 8rem is left beside it.
          cut ? 'max-md:min-w-32 max-md:flex-1' : 'max-md:flex-auto'
        )}
      >
        {children}
      </dd>
    </div>
  )
}

export interface PropertyFoldProps {
  /** The closed label, e.g. "Asset, dates and more". */
  label: string
  /** The open label, e.g. "Fewer details". */
  openLabel?: string
  children: React.ReactNode
}

/** Phone only: the rows after the first group stay folded until asked for. */
export function PropertyFold({ label, openLabel, children }: PropertyFoldProps) {
  const [open, setOpen] = React.useState(false)
  const id = React.useId()
  return (
    <>
      <button
        type="button"
        data-slot="property-fold"
        aria-expanded={open}
        aria-controls={id}
        onClick={() => setOpen((v) => !v)}
        className="flex min-h-touch-target w-full items-center justify-between gap-2 rounded-sm text-start text-body font-semibold focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none md:hidden"
      >
        {open && openLabel ? openLabel : label}
        <ChevronDown
          className={cn('size-4 shrink-0 transition-transform', open && 'rotate-180')}
          aria-hidden
        />
      </button>
      <div id={id} data-slot="property-fold-body" className={cn(!open && 'max-md:hidden')}>
        {children}
      </div>
    </>
  )
}
