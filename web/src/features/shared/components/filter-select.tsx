'use client'

import * as React from 'react'
import { ChevronDown, X } from 'lucide-react'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'
import { ToolbarSlot } from './toolbar-slot'

/**
 * The list-state model (research/249 R21, amended): the state or status of a
 * list's rows is a filter, never a second tab row or a segmented control. On
 * a list without the Add-filter registry it is this control at the start of
 * the list toolbar: a filter token that reads "Status: Pending", opens a menu
 * of every value with its count, keeps its value in the URL (the page passes
 * `useUrlFilter`), and can be cleared back to all rows.
 *
 * A list's fixed scopes (Findings: Practice, State) are base chips: this
 * control with `clearable={false}` and `foldLabel`, first after the search.
 * They are never removed; on a narrow toolbar the key ("Practice:") folds away
 * and stays in the accessible name.
 *
 * A segmented control is only for the view mode of the same rows (table,
 * board, analytics) at the end of the toolbar.
 */
export interface FilterSelectOption<V extends string> {
  value: V
  label: string
  /** Rows with this value, in the viewer's scope; undefined while loading. */
  count?: number
}

export interface FilterSelectProps<V extends string> {
  /** What is filtered ("Status"); the token reads "Status: Pending". */
  label: string
  /** The current value; `allValue` (default '') means no filter. */
  value: V | ''
  options: FilterSelectOption<V>[]
  onChange: (value: V | '') => void
  /** The value that means every row. Default ''. */
  allValue?: V | ''
  /** Count of every row, shown beside "All" in the menu. */
  allCount?: number
  /** Label of the no-filter entry. Default "All". */
  allLabel?: string
  /**
   * false: one value is always chosen (the rows are of different kinds, e.g.
   * "Show: Origins"); no "All" entry and no clear button. Default true.
   */
  clearable?: boolean
  /**
   * Hide the key ("Practice:") when the toolbar is narrow (under 56rem), so a
   * base chip reads just its value there. The key stays in the accessible name.
   * A clearable select with no value chosen reads its key there ("State")
   * instead of "All", so two selects on one list never both read "All".
   */
  foldLabel?: boolean
  /**
   * Every value label the control can ever show (default: the options, and
   * "All" when clearable). The token's place in the toolbar is as wide as the
   * longest (up to 7rem of value, 8rem with `holdWidth`), so choosing a value, or options arriving
   * later, never moves what follows. Pass the whole set when `options` lists
   * only some of it.
   */
  sizeLabels?: readonly string[]
  /**
   * The value is cut to 8rem (a fixed scope chip): a longer one ends in an ellipsis, whole in its
   * title, so even it never widens the token's place. Without it a value
   * longer than the reserve is shown whole (up to 15rem) and widens it.
   */
  holdWidth?: boolean
  /** The menu opened or closed: lets a page read what only the menu shows when it opens. */
  onOpenChange?: (open: boolean) => void
  /** What the values mean, under them in the menu. One short sentence. */
  help?: string
  className?: string
}

/** Hidden while the toolbar is narrow (under 56rem) or folds its labels. */
const FOLD_HIDDEN = '@max-4xl/toolbar:hidden group-data-[fold=true]/toolbar:hidden'

/**
 * The trigger and the clear button span the whole token, its 1 px border
 * included: the box is the control height (36 px on a phone), so their hit
 * area is too, instead of the 34 px left inside the border. The clear button
 * is icon-only, so it is a square of that height (`aspect-square`); its room
 * is the same square.
 */
const FULL_BOX_HEIGHT = '-my-px h-[calc(100%+2px)]'

export function FilterSelect<V extends string>({
  label,
  value: value_,
  options,
  onChange,
  allValue = '',
  allCount,
  allLabel,
  clearable = true,
  foldLabel = false,
  sizeLabels,
  holdWidth = false,
  onOpenChange,
  help,
  className,
}: FilterSelectProps<V>) {
  const { t, locale } = useTranslation()
  const all = allLabel ?? t('common.filter.all', 'All')
  const current = options.find((o) => o.value === value_)
  const filtered = clearable && value_ !== allValue && Boolean(current)
  // Folded with nothing chosen: the key stands in for "All".
  const keyForAll = foldLabel && clearable
  const fmt = React.useMemo(() => new Intl.NumberFormat(locale), [locale])
  const count = (n?: number) =>
    typeof n === 'number' ? (
      <span className="ms-auto ps-4 tabular-nums text-muted-foreground">{fmt.format(n)}</span>
    ) : null

  const value = current?.label ?? all
  const shown =
    keyForAll && !filtered ? (
      <>
        <span className={FOLD_HIDDEN}>{all}</span>
        <span
          data-slot="filter-select-key"
          className="hidden @max-4xl/toolbar:inline group-data-[fold=true]/toolbar:inline"
        >
          {label}
        </span>
      </>
    ) : (
      value
    )
  const box =
    'h-control-field max-w-full min-w-0 items-center rounded-md border border-button-border text-body max-md:h-control-touch max-md:text-dense'

  // Two layers (owner reports 2026-11-27 and 2026-11-28):
  // - the place: an invisible copy of the token, in the flow, as wide as the
  //   longest of its values (up to 7rem) with the clear button's square, or
  //   as the value shown when that is longer (whole up to 15rem; never with
  //   `holdWidth`, which cuts it to the reserve). It is what the toolbar lays
  //   out, so choosing a value, adding a filter or options
  //   arriving never move what follows, and the toolbar
  //   never folds because a value changed;
  // - the token itself, drawn over the whole place: its box is as wide as
  //   the place, so two filters side by side show no empty gap between them.
  //   The value starts the box and the chevron ends it (the clear button
  //   after it once filtered), so the room left over is inside the box like
  //   any select's, never a hole in the toolbar.
  const valueCopy = (text: string, extra?: string) => (
    <span data-label={text} className={cn('before:content-[attr(data-label)]', extra)} />
  )
  return (
    <span
      data-slot="filter-select-slot"
      className={cn('relative inline-flex max-w-full min-w-0 align-middle', className)}
    >
      <span
        aria-hidden="true"
        data-slot="filter-select-place"
        className={cn(box, 'pointer-events-none invisible inline-flex select-none')}
      >
        <span className="inline-flex min-w-0 items-center gap-1.5 ps-3 pe-2">
          {/* Generated content only: the copy adds no text to the page. */}
          {valueCopy(`${label}:`, cn('truncate', foldLabel && FOLD_HIDDEN))}
          <ToolbarSlot
            className={cn(holdWidth ? 'max-w-32' : 'max-w-60', 'font-medium')}
            reserveClassName={holdWidth ? undefined : 'max-w-28'}
            options={[
              ...(sizeLabels ?? [...(clearable ? [all] : []), ...options.map((o) => o.label)]),
              // The key is one of the texts the token shows: it sizes the
              // place too, so folding and choosing a value move nothing.
              ...(keyForAll ? [label] : []),
            ]}
          >
            {keyForAll && !filtered ? (
              <>
                {valueCopy(all, FOLD_HIDDEN)}
                {valueCopy(
                  label,
                  'hidden @max-4xl/toolbar:inline group-data-[fold=true]/toolbar:inline'
                )}
              </>
            ) : (
              valueCopy(value)
            )}
          </ToolbarSlot>
          <ChevronDown className="size-4 shrink-0" />
        </span>
        {clearable ? <span className={cn(FULL_BOX_HEIGHT, 'me-1 aspect-square shrink-0')} /> : null}
      </span>
      <div
        data-slot="filter-select"
        data-filtered={filtered ? 'true' : 'false'}
        className={cn(box, 'absolute inset-0 flex bg-background', filtered && 'bg-muted/50')}
      >
        <DropdownMenu onOpenChange={onOpenChange}>
          <DropdownMenuTrigger
            data-slot="filter-select-trigger"
            className={cn(
              FULL_BOX_HEIGHT,
              'inline-flex min-w-0 flex-1 cursor-pointer items-center gap-1.5 rounded-md ps-3 pe-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring'
            )}
            aria-label={`${label}: ${value}`}
          >
            {/* One line always: a key that wraps runs out of the box. */}
            <span
              data-slot="filter-select-label"
              data-cut-tooltip=""
              title={label}
              className={cn('min-w-0 truncate text-muted-foreground', foldLabel && FOLD_HIDDEN)}
            >
              {label}:
            </span>
            {/* Whole up to 15rem (8rem with `holdWidth`), then an ellipsis;
                the full value stays in its title and the accessible name. */}
            <span
              data-slot="filter-select-value"
              data-cut-tooltip=""
              title={value}
              className={cn('min-w-0 truncate font-medium', holdWidth ? 'max-w-32' : 'max-w-60')}
            >
              {shown}
            </span>
            <ChevronDown aria-hidden className="ms-auto size-4 shrink-0 text-muted-foreground" />
          </DropdownMenuTrigger>
          <DropdownMenuContent>
            <DropdownMenuRadioGroup
              value={clearable ? (filtered ? value_ : allValue) : value_}
              onValueChange={(v) => onChange(v as V | '')}
            >
              {clearable && (
                <DropdownMenuRadioItem value={allValue}>
                  {all}
                  {count(allCount)}
                </DropdownMenuRadioItem>
              )}
              {options.map((o) => (
                <DropdownMenuRadioItem key={o.value} value={o.value}>
                  {o.label}
                  {count(o.count)}
                </DropdownMenuRadioItem>
              ))}
            </DropdownMenuRadioGroup>
            {help ? (
              <p
                data-slot="filter-select-help"
                className="mt-1 max-w-64 border-t px-2 py-1.5 text-xs text-muted-foreground"
              >
                {help}
              </p>
            ) : null}
          </DropdownMenuContent>
        </DropdownMenu>
        {filtered ? (
          <button
            type="button"
            data-slot="filter-select-clear"
            onClick={() => onChange(allValue)}
            aria-label={t('common.filter.clearNamed', 'Clear {name}', { name: label })}
            className={cn(
              FULL_BOX_HEIGHT,
              'group/clear me-1 inline-flex aspect-square shrink-0 cursor-pointer items-center justify-center focus-visible:outline-none'
            )}
          >
            {/* The look stays a 28 px square; the button is the full height. */}
            <span className="inline-flex size-7 items-center justify-center rounded-sm text-muted-foreground group-hover/clear:bg-accent group-hover/clear:text-foreground group-focus-visible/clear:ring-2 group-focus-visible/clear:ring-ring">
              <X aria-hidden className="size-4" />
            </span>
          </button>
        ) : null}
      </div>
    </span>
  )
}
