'use client'

/**
 * CSS-drawn visualizations: the heatmap (a matrix with every value printed,
 * shaded on one validated sequential ramp) and the items list (fix next, my
 * SLA due). The CTEM loop is loop-viz.tsx.
 */

import { EpssBar } from '@/components/ui/epss-bar'
import { KevBadge } from '@/components/ui/kev-badge'
import { PriorityBadge } from '@/components/ui/priority-badge'
import { isPriorityClass } from '@/lib/priority-colors'
import { Badge } from '@/components/ui/badge'
import { useTranslation } from '@/context/i18n-provider'
import { SEQUENTIAL_STEPS, sequentialStep } from '@/lib/chart-palette'
import { formatCount } from '@/lib/format-metric'
import { SEVERITY_DOT_COLORS, type SeverityLevel } from '@/lib/severity-colors'
import { cn } from '@/lib/utils'
import { DueLabel } from './due-label'
import { MatrixTable } from './table-viz'
import { ChartOrTable, DrillLink, useLabel } from './viz-parts'
import type { DrillFn, ItemsResult, MatrixResult } from './types'

/** The ramp step for a value between 0 and max (0 stays on the empty cell). */
export function heatStep(value: number, max: number): number {
  if (value <= 0 || max <= 0) return -1
  return Math.min(SEQUENTIAL_STEPS - 1, Math.floor((value / max) * SEQUENTIAL_STEPS))
}

const TOTAL_HEAD = 'self-end px-0.5 text-center text-xs leading-tight text-muted-foreground'
const TOTAL_CELL = 'flex h-8 items-center justify-center tabular-nums'

const isSeverity = (k: string): k is SeverityLevel => k in SEVERITY_DOT_COLORS

export function HeatmapViz({ result, drill }: { result: MatrixResult; drill?: DrillFn }) {
  const { t, locale } = useTranslation()
  const label = useLabel()
  const max = Math.max(0, ...result.cells.flat().map((v) => v ?? 0))
  let peak: { r: number; c: number; v: number } | null = null
  result.cells.forEach((row, i) =>
    row.forEach((v, j) => {
      if (v != null && v > 0 && (!peak || v > peak.v)) peak = { r: i, c: j, v }
    })
  )
  const top = peak as { r: number; c: number; v: number } | null
  const summary = top
    ? t('dashboardKit.summary.matrix', 'Highest: {row}, {col}: {n}', {
        row: label(result.rows[top.r]),
        col: label(result.cols[top.c]),
        n: formatCount(top.v, locale),
      })
    : undefined
  // Totals are plain figures, outside the colour scale.
  const totalLabel = t('dashboardKit.table.total', 'Total')
  const chart = (
    <div className="flex flex-col gap-2">
      <div
        className="grid gap-0.5 text-xs"
        style={{
          gridTemplateColumns: `minmax(4.5rem,auto) repeat(${result.cols.length + (result.row_totals ? 1 : 0)}, minmax(2.25rem,1fr))`,
        }}
      >
        <span />
        {/* Column headers wrap (two short lines on a phone) instead of truncating. */}
        {result.cols.map((c) => (
          <span
            key={c.key}
            className="self-end px-0.5 text-center text-xs leading-tight break-words text-muted-foreground"
          >
            {label(c)}
          </span>
        ))}
        {result.row_totals && <span className={TOTAL_HEAD}>{totalLabel}</span>}
        {result.rows.map((r, i) => (
          <div key={r.key} className="contents">
            <span className="flex min-w-0 items-center gap-1.5 pe-2 text-muted-foreground">
              {isSeverity(r.key) && (
                <span
                  className={cn('size-2 shrink-0 rounded-full', SEVERITY_DOT_COLORS[r.key])}
                  aria-hidden
                />
              )}
              <span className="truncate">{label(r)}</span>
            </span>
            {result.cols.map((c, j) => {
              const v = result.cells[i]?.[j] ?? null
              const step = v == null ? -1 : heatStep(v, max)
              const shade = step >= 0 ? sequentialStep(step) : null
              const text = `${label(r)}, ${label(c)}: ${formatCount(v, locale)}`
              const cell = (
                <span
                  className={cn(
                    'flex h-8 items-center justify-center rounded-sm tabular-nums',
                    !shade && 'bg-muted text-muted-foreground'
                  )}
                  style={shade ? { background: shade.fill, color: shade.ink } : undefined}
                  title={text}
                >
                  {formatCount(v, locale)}
                </span>
              )
              return (
                <DrillLink
                  key={c.key}
                  to={v ? drill?.({ series: r.key, key: c.key }) : undefined}
                  label={text}
                >
                  {cell}
                </DrillLink>
              )
            })}
            {result.row_totals && (
              <span className={TOTAL_CELL}>
                {formatCount(result.row_totals[i] ?? null, locale)}
              </span>
            )}
          </div>
        ))}
        {result.col_totals && (
          <div className="contents">
            <span className="self-center pe-2 text-muted-foreground">{totalLabel}</span>
            {result.cols.map((c, j) => (
              <span key={c.key} className={TOTAL_CELL}>
                {formatCount(result.col_totals?.[j] ?? null, locale)}
              </span>
            ))}
            {result.row_totals && <span />}
          </div>
        )}
      </div>
      {max > 0 && (
        <div className="flex items-center gap-1.5 text-xs text-muted-foreground" aria-hidden>
          <span>{t('dashboardKit.heatmap.fewer', 'Fewer')}</span>
          {Array.from({ length: SEQUENTIAL_STEPS }, (_, k) => (
            <span
              key={k}
              className="h-2.5 w-5 rounded-sm"
              style={{ background: sequentialStep(k).fill }}
            />
          ))}
          <span>{t('dashboardKit.heatmap.more', 'More')}</span>
          <span className="ms-auto tabular-nums">
            {t('dashboardKit.heatmap.max', 'max {n}', { n: formatCount(max, locale) })}
          </span>
        </div>
      )}
    </div>
  )
  return (
    <ChartOrTable
      summary={summary}
      chart={chart}
      table={<MatrixTable result={result} drill={drill} />}
    />
  )
}

export function ItemsViz({
  result,
  viewAllHref,
  limit = 10,
}: {
  result: ItemsResult
  /** The full list in the same order and filter. */
  viewAllHref?: string
  limit?: number
}) {
  const { t, locale } = useTranslation()
  const rows = result.rows.slice(0, limit)
  return (
    <div className="@container flex min-h-0 flex-1 flex-col gap-1">
      <ul className="flex flex-col divide-y">
        {rows.map((r) => {
          // A finding with no severity or the stored "none" still gets a dot
          // slot, so the priority badge and title line up with every other row.
          const rawSev = r.severity === 'none' ? 'info' : r.severity
          const sev = rawSev && isSeverity(rawSev) ? rawSev : null
          const sevLabel = sev ? t(`severity.${sev}`, sev) : t('severity.unknown', 'Unknown')
          const body = (
            <div
              data-testid="items-row"
              className="flex flex-col gap-0.5 py-1.5 text-sm @xl:flex-row @xl:items-center @xl:gap-2"
            >
              <div className="flex min-w-0 items-center gap-2 @xl:flex-1">
                <span
                  className="inline-flex size-2 shrink-0 items-center"
                  title={sevLabel}
                  data-testid="items-severity-dot"
                >
                  <span
                    className={cn(
                      'size-2 rounded-full',
                      sev ? SEVERITY_DOT_COLORS[sev] : 'bg-muted-foreground/40'
                    )}
                    aria-hidden
                  />
                  <span className="sr-only">{sevLabel}</span>
                </span>
                {r.priority &&
                  (isPriorityClass(r.priority) ? (
                    <PriorityBadge priorityClass={r.priority} />
                  ) : (
                    <Badge variant="outline" className="shrink-0 tabular-nums">
                      {r.priority}
                    </Badge>
                  ))}
                {r.kev && <KevBadge label={t('dashboardKit.items.kev', 'KEV')} />}
                {/* The title is what people need: it keeps the most room and
                    never gives way to the host, the EPSS bar or the due text. */}
                {r.title?.trim() ? (
                  <span
                    data-cut-tooltip
                    title={r.title}
                    className="min-w-0 flex-1 line-clamp-2 break-words @xl:line-clamp-1 @xl:min-w-[8rem]"
                  >
                    {r.title}
                  </span>
                ) : (
                  <span className="min-w-0 flex-1 line-clamp-2 text-muted-foreground @xl:line-clamp-1 @xl:min-w-[8rem]">
                    {t('dashboardKit.items.untitled', 'Untitled finding')}
                  </span>
                )}
              </div>
              {/* Host, EPSS bar and due text: under the title in a narrow card,
                  after it in a wide one, and they give way first. */}
              <div className="flex min-w-0 items-center gap-2 ps-4 @xl:ps-0">
                {r.asset && (
                  <span
                    data-cut-tooltip
                    title={r.asset}
                    className="min-w-0 flex-1 truncate text-xs text-muted-foreground @xl:max-w-[10rem] @xl:flex-none"
                  >
                    {r.asset}
                  </span>
                )}
                {/* It has room on a second line, and again in a very wide row. */}
                <EpssBar
                  score={r.epss}
                  className="hidden shrink-0 @md:inline-flex @xl:hidden @3xl:inline-flex"
                />
                <span className="ms-auto shrink-0 @xl:ms-0">
                  <DueLabel dueAt={r.due_at} />
                </span>
              </div>
            </div>
          )
          return (
            <li key={r.id}>
              <DrillLink to={r.href} className="block hover:bg-accent/40">
                {body}
              </DrillLink>
            </li>
          )
        })}
      </ul>
      {viewAllHref && (
        <DrillLink
          to={viewAllHref}
          className="mt-auto self-end pt-1 text-xs text-primary hover:underline"
        >
          {result.total != null
            ? t('dashboardKit.items.viewAll', 'View all {n}', {
                n: formatCount(result.total, locale),
              })
            : t('dashboardKit.items.viewAllNoCount', 'View all')}
        </DrillLink>
      )}
    </div>
  )
}
