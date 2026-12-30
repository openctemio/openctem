'use client'

import * as React from 'react'
import Link from '@/components/link'
import { Delta, type DeltaTone } from '@/components/ui/delta'
import { Skeleton } from '@/components/ui/skeleton'
import { Sparkline } from '@/components/ui/sparkline'
import { useTranslation } from '@/context/i18n-provider'
import { safeHref } from '@/lib/safe-href'
import { cn } from '@/lib/utils'
import { formatTotal } from '../lib/capped-count'
import { useSettleSignal } from './settle-group'

/**
 * Page anatomy rules for a metric strip: research/244. A number earns a tile
 * only when it opens its list (`href`) or filters the list below (`onClick`);
 * at most `METRIC_STRIP_MAX` tiles; red or amber only for a real problem
 * state and only while the count is positive; a zero is a muted 0, never
 * hidden (a strip over a list whose tiles all count zero, or whose list is
 * empty, is not drawn at all: the empty state says it).
 */
export const METRIC_STRIP_MAX = 5

/** Characters past which a tile label is long (wraps in a third of a phone). */
const LONG_LABEL = 22

export interface MetricStripItem {
  key: string
  label: string
  value: number | string | React.ReactElement
  /** The count behind a numeric value stopped at it: shown as "10,000+". */
  capped?: boolean
  /** Small caption after the value. */
  hint?: string
  /**
   * `danger` / `warning` colour the value only while it is a positive number
   * (failed, overdue, breached). A zero is good news and stays neutral: a red
   * "0" reads as an alarm that isn't one. Never use them for a plain total.
   */
  tone?: 'default' | 'danger' | 'warning'
  /**
   * Extra content under the value (a one-line explanation, a small
   * breakdown bar). Keep it short: the strip is a summary, not a card.
   */
  detail?: React.ReactNode
  /**
   * The detail's place while loading, for a detail taller than one line (a
   * bar with a legend): the same shape with skeletons, so the strip keeps
   * its height when the numbers arrive. Without it a one-line skeleton holds
   * the place.
   */
  detailLoading?: React.ReactNode
  /** What the number counts, shown as the cell's tooltip. */
  description?: string
  /**
   * The change against the previous period, drawn with the shared `Delta`.
   * The caller formats `text` and the words (unit and language) and says
   * whether the change is good (`tone`: better, worse, flat, neutral).
   */
  delta?: {
    value: number
    text: string
    tone: DeltaTone
    against?: string
    verdict?: string | null
  }
  /**
   * A small trend under the value (shared `Sparkline`: one image with a text
   * `summary`, at least two points). Not shown while loading or on error.
   */
  spark?: { values: Array<number | null>; summary: string }
  /** The list this number counts. The tile becomes a link to it. */
  href?: string
  /** Filter the list below by this metric. The tile becomes a toggle button. */
  onClick?: () => void
  /** The filter this metric applies (or the list it links to) is current. */
  active?: boolean
  /**
   * The tile is the view the list opens on: its total (the click clears the
   * strip's filters) or the page's first view. It is `active` at rest and
   * pressed then (`aria-pressed`), but never filled: the list's normal state
   * is not a selection, and a filled first tile at rest read as a highlight
   * with no meaning. Only a tile that narrows or changes the list is filled
   * while it applies.
   */
  isDefault?: boolean
  /**
   * There is no figure to open (too little data to measure): the tile states
   * why instead of a number, so it is the one tile that may be neither a link
   * nor a toggle.
   */
  notMeasured?: boolean
}

/**
 * Columns for the tablet grid: up to 4 metrics share one row, more split into
 * two rows as evenly as possible (5 → 3+2, 7 → 4+3), never a lone metric.
 */
export function smColumns(count: number): number {
  return count <= 4 ? Math.max(count, 1) : Math.min(Math.ceil(count / 2), 4)
}

/**
 * Phone grid span (out of 6 tracks) of tile `index` in a strip of `count`:
 * every row is full and no tile sits alone.
 *
 * Number-only tiles fit thirds (about 120px on a 390px phone). A strip whose
 * tiles carry a detail line (`detailed`) never uses thirds: a sentence in a
 * 120px column wraps word by word and runs into the next tile. Its tiles take
 * halves, and the first one the whole row when the count is odd.
 */
export function phoneSpan(count: number, index: number, detailed = false): 2 | 3 | 6 {
  if (count <= 1) return 6
  if (detailed) return count % 2 === 1 && index === 0 ? 6 : 3
  if (count === 3) return 2
  if (count === 5) return index < 3 ? 2 : 3
  if (count === 2 || count === 4) return 3
  // More than five is refused by the anatomy (warned above); keep rows of three.
  return 2
}

const PHONE_SPAN_CLASS = { 2: 'col-span-2', 3: 'col-span-3', 6: 'col-span-6' } as const

/** The tooltip of a failed strip: a given reason text, else the standard one; none when nothing failed. */
export function metricsFailure(error: unknown, standard: string): string | undefined {
  if (!error) return undefined
  return typeof error === 'string' && error.trim() !== '' ? error : standard
}

/**
 * A page's headline numbers as one divided strip (no corner icons, no card per
 * number); the list below stays the focus. Plain elements, not a definition
 * list: a tile is often a link or a button, and a `<dl>` may hold only
 * `<dt>`/`<dd>` groups (axe definition-list, dlitem).
 *
 * Phone (research/244 mobile decision M2): compact tiles on a six-track
 * grid, at most two rows: 2 and 4 tiles in halves, 3 in thirds, 5 as three
 * thirds over two halves; smaller values; a long label wraps (never cut by an
 * ellipsis or a clamp, at any width). Never a sideways scroll. A strip with detail lines
 * or a caption (`hint`) uses halves (the first tile full width when the count
 * is odd) and shows them, so no sentence is squeezed into a third and no fact
 * lives only in a tooltip (`phoneSpan`).
 * Every tile starts at the top, whatever element it is: a `<button>` centres
 * its content by default, which pushed a toggle tile's label below its
 * neighbours'.
 * Tablet: balanced rows (`smColumns`). Desktop: one row.
 *
 * States: `loading` shows a skeleton per value; `error` shows "—" per value
 * with the reason as the tooltip, so the strip keeps its place and the page
 * does not jump when the numbers come back. Inside a `ListSettle` (or any
 * `SettleGroup`) a loading strip holds the section: its tile set may depend
 * on the data (a tile shown only when it applies), so the list's header is
 * shown once, with its final tiles.
 */
export function MetricStrip({
  items,
  loading = false,
  error: errorProp,
  embedded = false,
  listFirst = false,
  listEmpty = false,
  className,
}: {
  items: MetricStripItem[]
  loading?: boolean
  /**
   * The numbers could not be read. Pass the failed read's error (or a reason
   * text): each value shows "—" with the reason as its tooltip. Pass it for
   * every strip whose numbers come from a read that can fail; a strip over a
   * failed list otherwise shows zeros that look like data.
   */
  error?: unknown
  /**
   * The strip sits inside another frame (a dashboard widget) that already
   * draws the border, fill and padding: no outer border or fill, the strip
   * bleeds into the frame padding by the cell padding so the first figure
   * lines up with the frame's title, and cells are shorter. Dividers between
   * tiles stay.
   */
  embedded?: boolean
  /**
   * The strip sits above a list: on a phone it moves under the list (CSS
   * order, so nothing jumps after hydration) and the first row starts within
   * the top 45% of the screen. The parent must be the page's flex column
   * (a `PageStack`, or a fragment inside one).
   */
  listFirst?: boolean
  /**
   * The list the strip sums up is empty and nothing filters it: the strip is
   * not drawn. The list's empty state says it, and numbers counted elsewhere
   * must not contradict "nothing here yet" right above it.
   */
  listEmpty?: boolean
  className?: string
}) {
  const { t } = useTranslation()
  const error = metricsFailure(
    errorProp,
    t('common.metricsFailed', 'Could not read these numbers.')
  )
  useSettleSignal(loading)
  if (process.env.NODE_ENV !== 'production' && items.length > METRIC_STRIP_MAX) {
    console.warn(
      `MetricStrip: ${items.length} tiles; the page anatomy allows ${METRIC_STRIP_MAX}. Use quick views or filters for the rest.`
    )
  }
  // A strip over a list says nothing while the list is empty, or while every
  // tile counts zero: a row of zeros above an empty state is not drawn.
  const allZero =
    items.length > 0 && items.every((item) => typeof item.value === 'number' && item.value === 0)
  // A strip whose tile is the filter in use stays: it is the way back.
  const filtering = items.some((item) => item.active)
  if (!loading && !error && (listEmpty || (listFirst && allZero && !filtering))) return null
  const detailed = items.some(
    (item) => (item.detail != null && item.detail !== false) || item.delta != null
  )
  // A long label (a Vietnamese one, often) wraps to two lines: such a strip
  // never uses thirds on a phone, and every label keeps two lines so the
  // values of a row stay on one baseline.
  const longLabels = items.some((item) => item.label.length > LONG_LABEL)
  // A caption is part of the figure ("46 / 100", "9, 0 without an owner"),
  // never only a tooltip: a phone has no hover. A third has no room for it,
  // so a strip with a caption uses halves on a phone and shows it.
  const hinted = items.some((item) => item.hint != null && item.hint !== '')
  const halves = detailed || longLabels || hinted
  // One row only when the strip itself is wide enough (a container query, not
  // the window): at 1024 px with the sidebar open a dashboard widget is about
  // 690 px wide, and five tiles in one row cut "Time to fix, median" to
  // "Time to fix, medi…". Below 768 px of strip the tablet rows apply.
  return (
    <div
      data-slot="metric-strip-frame"
      className={cn('@container min-w-0', listFirst && 'max-md:order-last', className)}
    >
      <div
        data-slot="metric-strip"
        // Marks the halves layout on a phone (a detail line, a long label or a caption).
        data-detailed={halves || undefined}
        className={cn(
          'grid grid-cols-6 overflow-hidden',
          embedded ? '-mx-3 sm:-mx-4' : 'rounded-lg border bg-card',
          // The strip spans its column at every width, so it ends where the
          // list under it ends (owner 2026-12-20: a 3-tile strip stopped at
          // 1,623 px above a table that ran to 1,873 px).
          'sm:grid-cols-[repeat(var(--metric-cols-sm),minmax(0,1fr))] @3xl:grid-cols-[repeat(var(--metric-cols),minmax(0,1fr))]'
        )}
        style={
          {
            '--metric-cols': items.length,
            '--metric-cols-sm': smColumns(items.length),
          } as React.CSSProperties
        }
      >
        {items.map((item, index) => {
          const span = phoneSpan(items.length, index, halves)
          const numeric = typeof item.value === 'number'
          const zero = numeric && item.value === 0
          const positive = numeric && (item.value as number) > 0
          const alarming = item.tone === 'danger' && positive
          const warning = item.tone === 'warning' && positive
          const body = (
            <>
              <span
                data-slot="metric-label"
                className={cn(
                  // A label is never cut, by an ellipsis or a clamp: it wraps
                  // ("mất kết nối, SDK, heart…" hid what the number counts).
                  'block break-words text-xs text-muted-foreground',
                  // The label takes the tile's spare height, so the values of
                  // a row stay on one line whatever their labels' lengths
                  // (tiles of a grid row are one height). A detailed strip
                  // keeps its labels at the top: its details differ in height.
                  !detailed && 'grow',
                  // Two lines held where a label is likely to wrap.
                  longLabels ? 'min-h-8' : span === 2 && 'min-h-8 sm:min-h-0'
                )}
              >
                {item.label}
              </span>
              <span
                data-slot="metric-value"
                className="mt-0.5 flex flex-wrap items-baseline gap-x-1.5"
              >
                {loading ? (
                  // The value's own line height (text-lg 28px, text-kpi 32px), so
                  // the tile keeps its height when the number arrives.
                  <span className="flex h-7 items-center sm:h-8">
                    <Skeleton className="h-6 w-12 sm:h-7 sm:w-14" />
                  </span>
                ) : error ? (
                  <span
                    className="text-section tabular-nums tracking-tight text-muted-foreground sm:text-kpi"
                    title={error}
                  >
                    —
                  </span>
                ) : (
                  <span
                    className={cn(
                      // Tight tracking is for the figure itself: set in em at
                      // 32 px it is inherited as px, so a status pill inside
                      // (12 px) ran its words together ("Allanswering").
                      // A state pill (one-line by default) takes the tile's width
                      // and wraps its words under the icon when they do not fit,
                      // never running out of the tile or ending in an ellipsis
                      // ("Chưa đăng ký sensor nào" ran 11 px out of a phone tile).
                      'max-w-full min-w-0 text-section tabular-nums tracking-tight sm:text-kpi [&_*]:tracking-normal',
                      '[&_[data-slot=health-status]]:items-start [&_[data-slot=health-status]]:whitespace-normal [&_[data-slot=health-status]>span:last-child]:overflow-visible [&_[data-slot=health-status]>span:last-child]:text-clip [&_[data-slot=health-status]>span:last-child]:whitespace-normal',
                      zero && 'text-muted-foreground',
                      alarming && 'text-destructive',
                      warning && 'text-warning'
                    )}
                  >
                    {numeric ? formatTotal(item.value as number, item.capped, t) : item.value}
                  </span>
                )}
                {item.hint && !loading && !error ? (
                  // Shown at every width (the strip uses halves on a phone for
                  // it). Its own flex item: a caption that does not fit beside
                  // the value moves under it whole, never split mid-phrase.
                  <span data-slot="metric-hint" className="text-xs text-muted-foreground">
                    {item.hint}
                  </span>
                ) : null}
              </span>
              {item.delta && !loading && !error ? (
                <Delta
                  className="mt-1"
                  delta={item.delta.value}
                  text={item.delta.text}
                  tone={item.delta.tone}
                  against={item.delta.against}
                  verdict={item.delta.verdict}
                />
              ) : null}
              {item.spark && !loading && !error ? (
                <Sparkline
                  values={item.spark.values}
                  summary={item.spark.summary}
                  height={24}
                  className="mt-1 h-6 w-full"
                />
              ) : null}
              {item.detail && !error ? (
                loading && item.detailLoading ? (
                  <span
                    data-slot="metric-detail"
                    className="mt-1 block min-w-0 text-xs"
                    aria-hidden
                  >
                    {item.detailLoading}
                  </span>
                ) : loading ? (
                  // Holds the detail line's place (12px text, 16px line).
                  <span data-slot="metric-detail" className="mt-1 flex h-4 items-center">
                    <Skeleton className="h-3 w-24" />
                  </span>
                ) : (
                  <span
                    data-slot="metric-detail"
                    className="mt-1 block min-w-0 text-xs text-muted-foreground"
                  >
                    {item.detail}
                  </span>
                )
              ) : null}
            </>
          )
          const cellClass = cn(
            'flex min-w-0 flex-col items-stretch justify-start -ms-px -mt-px border-s border-t px-3 text-start sm:col-span-1 sm:px-4',
            embedded ? 'py-1.5 sm:py-2' : 'py-2 sm:py-2.5',
            PHONE_SPAN_CLASS[span],
            item.active && !item.isDefault && 'bg-accent'
          )
          const interactive =
            'transition-colors hover:bg-accent/60 focus-visible:relative focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring'
          // Pages pass their own routes, but the strip treats the value like any
          // href: an unsafe one renders the tile without a link.
          const href = item.href ? safeHref(item.href) : undefined
          if (href) {
            return (
              <Link
                key={item.key}
                href={href}
                aria-current={item.active ? 'page' : undefined}
                title={item.description ?? item.hint}
                data-slot="metric-tile"
                className={cn(cellClass, interactive)}
              >
                {body}
              </Link>
            )
          }
          if (item.onClick) {
            return (
              <button
                key={item.key}
                type="button"
                onClick={item.onClick}
                aria-pressed={item.active ?? false}
                title={item.description ?? item.hint}
                data-slot="metric-tile"
                className={cn(cellClass, interactive)}
              >
                {body}
              </button>
            )
          }
          return (
            <div
              key={item.key}
              className={cellClass}
              title={item.description ?? item.hint}
              data-slot="metric-tile"
              data-state={item.notMeasured ? 'not-measured' : undefined}
            >
              {body}
            </div>
          )
        })}
      </div>
    </div>
  )
}
