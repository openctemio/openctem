'use client'

/**
 * Time-series visualizations: columns (flows such as opened or fixed per
 * bucket, stacked by series), area/line (stocks such as open findings over
 * time) and diverging bars (opened up, fixed down, with the net in words).
 * One y-axis only; every chart has a table view and a legend from two series.
 */

import { useId, useMemo } from 'react'
import { useRouter } from 'next/navigation'
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from '@/components/charts'
import { useTranslation } from '@/context/i18n-provider'
import { NONE_VAR, seriesFill, seriesVar } from '@/lib/chart-palette'
import { formatBucket, formatCount, formatMetric, type MetricUnit } from '@/lib/format-metric'
import { safeInternalHref } from '@/lib/safe-href'
import {
  CHART_AXIS,
  CHART_BAR_CURSOR,
  CHART_GRID,
  CHART_HEIGHT,
  CHART_LINE_CURSOR,
  CHART_REFERENCE,
  CHART_REFERENCE_LABEL,
} from '@/components/charts/chart-defaults'
import { SeriesTooltip, type SeriesTooltipMode } from './series-tooltip'
import { TimeSeriesTable } from './table-viz'
import { ChartOrTable, Legend, useLabel, usePrefersReducedMotion } from './viz-parts'
import type { DrillFn, Polarity, TimeSeriesResult } from './types'

export { CHART_HEIGHT }
/**
 * Plot height: at least 180 px (220 px from 640 px; shorter on a phone so a
 * chart and its legend fit one screen), and it grows with the card: a chart
 * in a row whose neighbour is taller fills its card instead of leaving a
 * blank band under its legend. The plot draws in an absolute box, so the
 * chart's own size never feeds back into the row's height.
 */
const PLOT_CLASS = 'relative min-h-[180px] flex-1 sm:min-h-[220px]'

type Row = Record<string, number | string>

/** One row per bucket, one column per series key (missing points are absent, never 0). */
export function toRows(result: TimeSeriesResult, sign: Record<string, number> = {}): Row[] {
  const byT = new Map<string, Row>()
  for (const s of result.series) {
    for (const p of s.points) {
      const row = byT.get(p.t) ?? { t: p.t }
      row[s.key] = (sign[s.key] ?? 1) * p.v
      byT.set(p.t, row)
    }
  }
  return Array.from(byT.values()).sort((a, b) => String(a.t).localeCompare(String(b.t)))
}

/**
 * Per series: its label, its colour (lines, strokes), the CSS background of its
 * legend swatch and the SVG fill of its bars/areas. "none" (no value) is a
 * hatch in both, so it never reads as one of the classes.
 */
function useSeriesMeta(result: TimeSeriesResult) {
  const label = useLabel()
  const hatchId = `viz-hatch-${useId().replace(/[^a-zA-Z0-9_-]/g, '')}`
  return {
    hatchId,
    meta: result.series.map((s, i) => ({
      key: s.key,
      label: label(s),
      color: seriesVar(s.key, i),
      swatch: seriesFill(s.key, i),
      fill: s.key === 'none' ? `url(#${hatchId})` : seriesVar(s.key, i),
    })),
  }
}

/**
 * The chart Tooltip's props: the shared SeriesTooltip over the chart's own
 * rows, no slide animation (it trailed the pointer), and above the plot.
 */
function tooltipProps(
  rows: Row[],
  meta: ReturnType<typeof useSeriesMeta>['meta'],
  mode: SeriesTooltipMode,
  bucket: TimeSeriesResult['bucket'],
  unit: MetricUnit,
  cursor: object,
  polarity: Polarity
) {
  const swatches = meta.map((m) => ({ key: m.key, label: m.label, swatch: m.swatch }))
  return {
    cursor,
    isAnimationActive: false,
    wrapperStyle: { outline: 'none', zIndex: 10 },
    content: ({ active, label }: { active?: boolean; label?: string | number }) => (
      <SeriesTooltip
        active={active}
        label={label}
        rows={rows}
        meta={swatches}
        mode={mode}
        bucket={bucket}
        unit={unit}
        polarity={polarity}
      />
    ),
  }
}

/** The SVG hatch for "none", referenced by the fills above. */
function hatchDefs(id: string) {
  return (
    <defs>
      <pattern
        id={id}
        width={4}
        height={4}
        patternUnits="userSpaceOnUse"
        patternTransform="rotate(45)"
      >
        <rect width={1.5} height={4} fill={NONE_VAR} />
      </pattern>
    </defs>
  )
}

/** "Aug 7 to Oct 23. Latest: P0 20, P1 35, P2 42" — the accessible name of a series chart. */
function useSeriesSummary(result: TimeSeriesResult, unit: MetricUnit = 'count') {
  const { t, locale } = useTranslation()
  const label = useLabel()
  const ts = result.series.flatMap((s) => s.points.map((p) => p.t)).sort()
  if (ts.length === 0) return undefined
  const latest = result.series
    .map((s) => {
      const last = s.points[s.points.length - 1]
      return last ? `${label(s)} ${formatMetric(last.v, unit, locale)}` : null
    })
    .filter(Boolean)
    .join(', ')
  return t('dashboardKit.summary.series', '{from} to {to}. Latest: {values}', {
    from: formatBucket(ts[0], result.bucket, locale),
    to: formatBucket(ts[ts.length - 1], result.bucket, locale),
    values: latest,
  })
}

function useDrillNavigate(drill?: DrillFn) {
  const router = useRouter()
  return (sel: { series?: string; t?: string }) => {
    const href = safeInternalHref(drill?.(sel))
    if (href) router.push(href)
  }
}

interface SeriesVizProps {
  result: TimeSeriesResult
  unit?: MetricUnit
  drill?: DrillFn
  /** Which way is good for the plotted figure; colours the tooltip's changes. */
  polarity?: Polarity
}

export function ColumnViz({
  result,
  unit = 'count',
  drill,
  polarity = 'neutral',
  stacked = true,
}: SeriesVizProps & { stacked?: boolean }) {
  const { locale } = useTranslation()
  const reduced = usePrefersReducedMotion()
  const { meta, hatchId } = useSeriesMeta(result)
  const rows = useMemo(() => toRows(result), [result])
  const go = useDrillNavigate(drill)
  const motion = reduced ? { isAnimationActive: false } : {}
  const summary = useSeriesSummary(result, unit)
  return (
    <ChartOrTable
      summary={summary}
      chart={
        <div className="flex flex-1 flex-col gap-2">
          <div className={PLOT_CLASS}>
            <div className="absolute inset-0">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={rows} margin={{ top: 4, right: 4, bottom: 0, left: -12 }}>
                  {hatchDefs(hatchId)}
                  <CartesianGrid {...CHART_GRID} />
                  <XAxis
                    dataKey="t"
                    {...CHART_AXIS}
                    tickFormatter={(v: string) => formatBucket(v, result.bucket, locale)}
                  />
                  <YAxis
                    {...CHART_AXIS}
                    allowDecimals={false}
                    tickFormatter={(v: number) => formatCount(v, locale)}
                  />
                  <Tooltip
                    {...tooltipProps(
                      rows,
                      meta,
                      stacked ? 'stack' : 'lines',
                      result.bucket,
                      unit,
                      CHART_BAR_CURSOR,
                      polarity
                    )}
                  />
                  {meta.map((m, i) => (
                    <Bar
                      key={m.key}
                      dataKey={m.key}
                      name={m.label}
                      fill={m.fill}
                      stackId={stacked ? 'a' : undefined}
                      // A few buckets on a wide card stay bars, not blocks.
                      maxBarSize={48}
                      stroke="var(--card)"
                      strokeWidth={stacked ? 2 : 1}
                      radius={!stacked || i === meta.length - 1 ? [4, 4, 0, 0] : 0}
                      cursor={drill ? 'pointer' : undefined}
                      onClick={(d: { payload?: Row }) =>
                        go({ series: m.key, t: String(d?.payload?.t ?? '') })
                      }
                      {...motion}
                    />
                  ))}
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
          <Legend entries={meta.map((m) => ({ ...m, color: m.swatch }))} />
        </div>
      }
      table={<TimeSeriesTable result={result} unit={unit} drill={drill} />}
    />
  )
}

export function AreaLineViz({
  result,
  unit = 'count',
  drill,
  polarity = 'neutral',
  mode = 'area',
}: SeriesVizProps & { mode?: 'area' | 'line' }) {
  const { locale } = useTranslation()
  const label = useLabel()
  const reduced = usePrefersReducedMotion()
  const { meta, hatchId } = useSeriesMeta(result)
  const rows = useMemo(() => toRows(result), [result])
  const go = useDrillNavigate(drill)
  const motion = reduced ? { isAnimationActive: false } : {}
  const summary = useSeriesSummary(result, unit)
  const common = {
    data: rows,
    margin: { top: 4, right: 4, bottom: 0, left: -12 },
    onClick: (s: { activeLabel?: string | number } | null) =>
      s?.activeLabel != null && go({ t: String(s.activeLabel) }),
  }
  const axes = (
    <>
      <CartesianGrid {...CHART_GRID} />
      <XAxis
        dataKey="t"
        {...CHART_AXIS}
        tickFormatter={(v: string) => formatBucket(v, result.bucket, locale)}
      />
      <YAxis
        {...CHART_AXIS}
        allowDecimals={unit !== 'count'}
        tickFormatter={(v: number) => formatMetric(v, unit, locale)}
      />
      <Tooltip
        {...tooltipProps(
          rows,
          meta,
          mode === 'area' ? 'stack' : 'lines',
          result.bucket,
          unit,
          CHART_LINE_CURSOR,
          polarity
        )}
      />
      {(result.markers ?? []).map((mk) => (
        <ReferenceLine
          key={mk.t}
          x={mk.t}
          {...CHART_REFERENCE}
          label={{
            value: label({ key: mk.t, ...mk }),
            ...CHART_REFERENCE_LABEL,
            position: 'insideTopLeft',
          }}
        />
      ))}
    </>
  )
  return (
    <ChartOrTable
      summary={summary}
      chart={
        <div className="flex flex-1 flex-col gap-2">
          <div className={PLOT_CLASS}>
            <div className="absolute inset-0">
              <ResponsiveContainer width="100%" height="100%">
                {mode === 'area' ? (
                  <AreaChart {...common}>
                    {hatchDefs(hatchId)}
                    {axes}
                    {meta.map((m) => (
                      <Area
                        key={m.key}
                        dataKey={m.key}
                        name={m.label}
                        type="monotone"
                        stackId="a"
                        stroke="var(--card)"
                        strokeWidth={1.5}
                        fill={m.fill}
                        fillOpacity={1}
                        {...motion}
                      />
                    ))}
                  </AreaChart>
                ) : (
                  <LineChart {...common}>
                    {axes}
                    {meta.map((m) => (
                      <Line
                        key={m.key}
                        dataKey={m.key}
                        name={m.label}
                        type="monotone"
                        stroke={m.color}
                        strokeWidth={2}
                        dot={false}
                        activeDot={{ r: 4 }}
                        {...motion}
                      />
                    ))}
                  </LineChart>
                )}
              </ResponsiveContainer>
            </div>
          </div>
          <Legend entries={meta.map((m) => ({ ...m, color: m.swatch }))} />
        </div>
      }
      table={<TimeSeriesTable result={result} unit={unit} drill={drill} />}
    />
  )
}

const flowSum = (result: TimeSeriesResult, key: string) =>
  result.series.find((s) => s.key === key)?.points.reduce((a, p) => a + p.v, 0) ?? 0

/**
 * Change of the open count over the period: the server's own figure, or opened
 * minus fixed when the source has none.
 */
export function netOf(result: TimeSeriesResult): number {
  return result.net ?? flowSum(result, 'opened') - flowSum(result, 'fixed')
}

/**
 * What moved the open count, in words. Found and fixed are always said; each
 * other part only when it is not zero. What is left over was closed and is not
 * in "fixed": accepted, a false alarm, gone, or fixed and reopened since.
 */
export function useFlowParts(f: {
  opened: number
  fixed: number
  reopened: number
  held: number
  released: number
  net: number
}) {
  const { t, locale } = useTranslation()
  const other = Math.max(f.opened + f.reopened + f.released - f.fixed - f.held - f.net, 0)
  const say = (value: number) => ({ count: formatCount(value, locale) })
  const more = [
    f.reopened > 0 && t('dashboardKit.flow.partReopened', '{count} reopened', say(f.reopened)),
    f.held > 0 && t('dashboardKit.flow.partHeld', '{count} held for a check', say(f.held)),
    f.released > 0 &&
      t('dashboardKit.flow.partReleased', '{count} no longer held', say(f.released)),
    other > 0 &&
      t(
        'dashboardKit.flow.partOther',
        '{count, plural, one {# other closing} other {# other closings}}',
        { count: other }
      ),
  ].filter((part) => part !== false)
  const text = [
    t('dashboardKit.flow.partFound', '{count} found', say(f.opened)),
    t('dashboardKit.flow.partFixed', '{count} fixed', say(f.fixed)),
    ...more,
  ].join(', ')
  return { text, onlyFoundAndFixed: more.length === 0 }
}

export function DivergingViz({
  result,
  drill,
  polarity = 'neutral',
}: {
  result: TimeSeriesResult
  drill?: DrillFn
  /** Polarity of the open count (opened up is worse under down_good). */
  polarity?: Polarity
}) {
  const { t, locale } = useTranslation()
  const reduced = usePrefersReducedMotion()
  const { meta, hatchId } = useSeriesMeta(result)
  const rows = useMemo(() => toRows(result, { fixed: -1 }), [result])
  const go = useDrillNavigate(drill)
  const motion = reduced ? { isAnimationActive: false } : {}
  const net = netOf(result)
  const parts = useFlowParts({
    opened: flowSum(result, 'opened'),
    fixed: flowSum(result, 'fixed'),
    reopened: result.reopened ?? 0,
    held: result.held ?? 0,
    released: result.released ?? 0,
    net,
  })
  const figures = { n: formatCount(Math.abs(net), locale), parts: parts.text }
  const summary = parts.onlyFoundAndFixed
    ? net < 0
      ? t('dashboardKit.flow.fixingFaster', 'Fixing faster than finding: {n} fewer open', figures)
      : net > 0
        ? t('dashboardKit.flow.findingFaster', 'Finding faster than fixing: {n} more open', figures)
        : t('dashboardKit.flow.even', 'As many fixed as found')
    : net < 0
      ? t('dashboardKit.flow.fewerOpen', '{n} fewer open: {parts}', figures)
      : net > 0
        ? t('dashboardKit.flow.moreOpen', '{n} more open: {parts}', figures)
        : t('dashboardKit.flow.sameOpen', 'As many open as before: {parts}', figures)
  const range = useSeriesSummary(result)
  return (
    <ChartOrTable
      summary={
        range ? t('dashboardKit.summary.join', '{a}. {b}', { a: summary, b: range }) : summary
      }
      chart={
        <div className="flex flex-1 flex-col gap-2">
          <p className="text-xs text-muted-foreground" aria-hidden>
            {summary}
          </p>
          <div className={PLOT_CLASS}>
            <div className="absolute inset-0">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={rows}
                  stackOffset="sign"
                  margin={{ top: 4, right: 4, bottom: 0, left: -12 }}
                >
                  {hatchDefs(hatchId)}
                  <CartesianGrid {...CHART_GRID} />
                  <XAxis
                    dataKey="t"
                    {...CHART_AXIS}
                    tickFormatter={(v: string) => formatBucket(v, result.bucket, locale)}
                  />
                  <YAxis
                    {...CHART_AXIS}
                    allowDecimals={false}
                    tickFormatter={(v: number) => formatCount(Math.abs(v), locale)}
                  />
                  <ReferenceLine y={0} stroke="var(--border)" />
                  <Tooltip
                    {...tooltipProps(
                      rows,
                      meta,
                      'flow',
                      result.bucket,
                      'count',
                      CHART_BAR_CURSOR,
                      polarity
                    )}
                  />
                  {meta.map((m) => (
                    <Bar
                      key={m.key}
                      dataKey={m.key}
                      name={m.label}
                      fill={m.fill}
                      stackId="flow"
                      maxBarSize={48}
                      radius={m.key === 'fixed' ? [0, 0, 4, 4] : [4, 4, 0, 0]}
                      cursor={drill ? 'pointer' : undefined}
                      onClick={(d: { payload?: Row }) =>
                        go({ series: m.key, t: String(d?.payload?.t ?? '') })
                      }
                      {...motion}
                    />
                  ))}
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
          <Legend entries={meta.map((m) => ({ ...m, color: m.swatch }))} />
        </div>
      }
      table={<TimeSeriesTable result={result} drill={drill} />}
    />
  )
}
