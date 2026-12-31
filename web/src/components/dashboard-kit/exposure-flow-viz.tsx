'use client'

/**
 * The exposure flow (metric exposure.flow; api docs/architecture/dashboards.md,
 * "Exposure flow and intake"): sources on the left, the CTEM core in the
 * middle (findings received to new, a labelled ring of actionable findings by
 * priority class, the five stages), outcomes on the right. Every figure is a
 * link to the list it counts, and each figure is shown once.
 *
 * Hover, keyboard focus or a first tap lights an element and its path, dims
 * the rest and opens a tooltip (definition, figures, the list). The layout
 * follows the widget's own width (container queries, `flowBand`): from 900 px
 * three columns that fill the card (sources at the left edge, outcomes at the
 * right edge, the core taking the rest, its rings growing with it, the wires
 * spanning the space between); the core beside the outcomes with the sources
 * above from 660 px. Below that (a phone) the answer comes first: actionable
 * now with its priority split as one bar and four figures, the outcomes as a
 * grid, the stages as a list with their state in words, then the sources.
 * The core is three concentric rings read from the outside in (FlowRings):
 * findings received by source, new or reopened by source, actionable now by
 * priority class, the actionable total in the middle. A source keeps one
 * colour on its row and its two arcs.
 * Sources are a ranked bar list (RankedBars) by findings or assets, by tool or
 * by instance. Every shown source row has a wire to the rings, drawn between
 * measured rows; it carries the findings the row sent (a thin dashed line for
 * none), whatever the bars rank by. "Show table" gives the
 * same figures as tables. Research: research/359-exposure-flow-phone.
 */

import { useMemo, useRef } from 'react'
import { useRouter } from 'next/navigation'
import { useTranslation } from '@/context/i18n-provider'
import { categoricalVar } from '@/lib/chart-palette'
import { formatCount, formatMetric, formatTimeAgo } from '@/lib/format-metric'
import { PRIORITY_CHART_COLORS, isPriorityClass } from '@/lib/priority-colors'
import { SEVERITY_CHART_COLORS } from '@/lib/severity-colors'
import { toDisplayText } from '@/lib/untrusted-text'
import { cn } from '@/lib/utils'
import {
  FlowLink,
  FlowTip,
  tCount,
  dimClass,
  flowBand,
  useElementWidth,
  useFlowFocus,
  useWireAnchors,
  FlowWire,
  FlowWireLayer,
  wirePath,
  type FlowTipContent,
} from './flow-parts'
import { FRAMED_FIGURE, framedOverdue } from './framed-figure'
import { FlowRings, RingKey, type Ring } from './flow-rings'
import { RankedBars } from './ranked-bars'
import {
  SourceViewSwitchers,
  groupByInstance,
  healthNote,
  originLabel,
  sourceName,
  sourceRankRows,
  sourceViewFor,
  sourceWires,
  useSourceView,
} from './source-view'
import { StackedBar } from './stacked-bar'
import { ActHere, StageStateIcon, useStageFlag, useStageStateText } from './stage-state'
import { ChartOrTable } from './viz-parts'
import { receivedBreakdown } from '@/features/shared/lib/receipt-outcomes'
import type { FlowFigure, FlowResult, IntakeInstance, Stage } from './types'

/** Source rows with a value before "Show all": wide and mid cards, a phone. */
const MAX_SOURCES = 6
const MAX_SOURCES_PHONE = 5

/** An intake figure in a line of text: a whole phrase, 44 px tall on a phone or a touch screen. */
const INTAKE_LINK = 'inline-flex min-h-7 items-center hover:underline pointer-coarse:min-h-11'
const INTAKE_LINK_PHONE = 'inline-flex min-h-11 items-center hover:underline'

function classColor(key: string | undefined): string {
  return isPriorityClass(key) ? PRIORITY_CHART_COLORS[key] : 'var(--muted-foreground)'
}

function severityColor(key: string | undefined): string {
  return (
    SEVERITY_CHART_COLORS[(key ?? '') as keyof typeof SEVERITY_CHART_COLORS] ??
    'var(--muted-foreground)'
  )
}

/** A figure tile: a muted box that lights on hover (classes, outcomes). */
const FLOW_TILE = 'rounded-md bg-muted/40 hover:bg-muted focus-visible:bg-muted'

export function ExposureFlowViz({
  result,
  scope,
}: {
  result: FlowResult
  /** Whose numbers these are (the dashboard's read). */
  scope?: 'organization' | 'personal'
}) {
  const { t, locale } = useTranslation()
  const n = (v: number) => formatCount(v, locale)
  const counts = { actionable: n(result.actionable.value), open: n(result.open.value) }
  const summary = result.intake
    ? t(
        'dashboardKit.flow.summary',
        'Exposure flow: {received} received, {actionable} actionable, {open} open.',
        { ...counts, received: n(result.intake.totals.received) }
      )
    : t(
        'dashboardKit.flow.summaryScoped',
        'Exposure flow: {actionable} actionable, {open} open.',
        counts
      )
  return (
    <ChartOrTable
      chart={<FlowChart result={result} scope={scope} />}
      table={<FlowTable result={result} />}
      summary={summary}
      lead={
        <span className="flex flex-wrap gap-1.5 text-xs text-muted-foreground">
          <span className="rounded-sm bg-muted px-1.5 py-0.5 tabular-nums">
            {t('dashboardKit.flow.period', '{days} days', { days: result.days })}
          </span>
          <span className="rounded-sm bg-muted px-1.5 py-0.5">
            {scope === 'organization'
              ? t('dashboardKit.flow.scopeOrgChip', 'Organization')
              : t('dashboardKit.flow.scopeMineChip', 'Your scope')}
          </span>
        </span>
      }
    />
  )
}

interface Outcome {
  key: string
  label: string
  fig: FlowFigure
  sub?: boolean
  tone?: 'bad'
}

function FlowChart({ result, scope }: { result: FlowResult; scope?: 'organization' | 'personal' }) {
  const { t, locale } = useTranslation()
  const n = (v: number) => formatCount(v, locale)
  const ref = useRef<HTMLDivElement>(null)
  const router = useRouter()
  const { active, anchor, tipId, bind, containerProps } = useFlowFocus(ref)
  const [measure, group, setMeasure, setGroup] = useSourceView()
  const intake = result.intake
  const sources = useMemo(() => intake?.sources ?? [], [intake])
  // The band comes from the visual's own width first, so the rows it shows
  // exist before the wires measure them.
  const band = flowBand(useElementWidth(ref))
  const narrow = band === 'narrow'
  const { m, g, hasAssets, hasInstances } = sourceViewFor(sources, measure, group)
  const layout = useWireAnchors(
    ref,
    `${band}:${m}:${g}:${result.open.value}:${sources.map((x) => `${x.id}=${x.received}/${x.health}`).join(',')}`
  )
  // A source's colour follows the source (its place in the read), never its rank.
  const sourceColor = useMemo(() => {
    const out = new Map<string, string>()
    sources.forEach((s, i) => out.set(s.id, categoricalVar(i)))
    return out
  }, [sources])
  const actionableTotal = result.actionable.value
  const periodLabel = t('dashboardKit.flow.period', '{days} days', { days: result.days })
  const instances = useMemo(() => groupByInstance(t, sources), [t, sources])

  const outcomes: Outcome[] = [
    { key: 'open', label: t('dashboardKit.flow.outcome.open', 'Open'), fig: result.open },
    {
      key: 'past_sla',
      label: t('dashboardKit.flow.outcome.pastSla', 'Past SLA'),
      fig: result.past_sla,
      sub: true,
      tone: 'bad',
    },
    {
      key: 'in_progress',
      label: t('dashboardKit.flow.outcome.inProgress', 'In progress'),
      fig: result.in_progress,
    },
    { key: 'fixed', label: t('dashboardKit.flow.outcome.fixed', 'Fixed'), fig: result.fixed },
    {
      key: 'accepted',
      label: t('dashboardKit.flow.outcome.accepted', 'Accepted'),
      fig: result.accepted,
    },
    {
      key: 'false_positive',
      label: t('dashboardKit.flow.outcome.falsePositive', 'False positive'),
      fig: result.false_positive,
    },
  ]
  const outcome = (key: string) => outcomes.find((o) => o.key === key) as Outcome

  // One wire per shown source row, by tool or by instance, carrying the
  // findings it sent (what enters the funnel), whatever the bars rank by.
  const { wires: sourceWireRows, max: maxSource } = sourceWires(sources, instances, g)
  const maxOutcome = Math.max(1, ...outcomes.filter((o) => !o.sub).map((o) => o.fig.value))

  // What lights with what: a source lights its wire, the funnel and the
  // ring; a class its arc and the ring; an outcome its wire and the ring.
  // A source (its row, or either of its arcs) lights its row, both arcs and
  // its wire; a funnel figure lights its whole ring.
  const lit = (k: string): boolean => {
    if (!active) return false
    if (k === active) return true
    const src = /^[sn]:/.test(active) ? active.slice(2) : null
    if (src && (k === `s:${src}` || k === `n:${src}` || k === `w:s:${src}`)) return true
    if (active === 'f:received' && k.startsWith('s:')) return true
    if (active === 'f:new' && k.startsWith('n:')) return true
    if (active === 'f:actionable' && k.startsWith('p:')) return true
    if (k === 'ring') return /^(s|i|n|p|o|f):/.test(active)
    if (k === 'funnel') return /^(s|i|n|f):/.test(active)
    if (k.startsWith('w:')) return k.slice(2) === active
    return false
  }

  const activeClass = active?.startsWith('p:')
    ? result.classes.find((c) => `p:${c.key}` === active)
    : undefined

  const viewFindings = (count: number) =>
    tCount(
      t,
      'dashboardKit.flow.tip.viewFindings',
      'View {count} findings',
      'View {count} finding',
      count,
      {
        count: n(count),
      }
    )
  const viewReceipts = (count: number) =>
    tCount(
      t,
      'dashboardKit.flow.tip.viewReceipts',
      'View {count} receipts',
      'View {count} receipt',
      count,
      {
        count: n(count),
      }
    )
  const sensorActivity = (insts: IntakeInstance[] | undefined) => {
    const sensors = (insts ?? []).filter((i) => i.kind === 'sensor')
    if (sensors.length === 0) return undefined
    return [
      {
        label: t('dashboardKit.flow.tip.sensorActivity', 'Per-sensor activity'),
        href: sensors.length === 1 && sensors[0].sensor_href ? sensors[0].sensor_href : '/sensors',
      },
    ]
  }

  const tip = ((): FlowTipContent | null => {
    if (!active) return null
    if (active.startsWith('s:')) {
      const s = sources.find((x) => `s:${x.id}` === active)
      if (!s) return null
      const total = m === 'assets' ? (s.assets ?? 0) : s.received
      const allReceived = intake?.totals.received ?? 0
      const rows: Array<[string, string]> = [
        [t('dashboardKit.flow.tip.received', 'Findings received'), n(s.received)],
        [
          t('dashboardKit.flow.tip.shareReceived', 'Share of received'),
          `${allReceived > 0 ? Math.round((100 * s.received) / allReceived) : 0}%`,
        ],
        [t('dashboardKit.flow.tip.newOrReopened', 'New or reopened'), n(s.created + s.reopened)],
        [t('dashboardKit.flow.tip.seenAgain', 'Seen again'), n(s.still_detected)],
        [t('dashboardKit.flow.tip.notStored', 'Not stored'), n(s.not_stored)],
      ]
      if (s.assets != null && s.assets > 0) {
        rows.push([t('dashboardKit.flow.tip.assets', 'Assets discovered or updated'), n(s.assets)])
      }
      rows.push([
        t('dashboardKit.flow.tip.lastReceipt', 'Last receipt'),
        formatTimeAgo(s.last_at, locale),
      ])
      for (const i of s.instances ?? []) {
        const v = m === 'assets' ? (i.assets ?? 0) : i.received
        const share = total > 0 ? Math.round((100 * v) / total) : 0
        const note = healthNote(t, i, locale)
        rows.push([toDisplayText(i.name, 60), `${n(v)} (${share}%)${note ? `, ${note}` : ''}`])
      }
      return {
        title: sourceName(t, s),
        rows,
        definition:
          s.kind === 'platform'
            ? t(
                'dashboardKit.flow.tip.platformDef',
                'Findings the platform derived while ingesting other reports (for example a known-vulnerable version on a discovered service). An organization figure.'
              )
            : t(
                'dashboardKit.flow.tip.sourceDef',
                'Findings this source reported in the period, from its import and run receipts. An organization figure.'
              ),
        link: { label: viewReceipts(s.receipts), href: s.drill },
        more: sensorActivity(s.instances),
      }
    }
    if (active.startsWith('n:')) {
      const s = sources.find((x) => `n:${x.id}` === active)
      if (!s) return null
      const v = s.created + s.reopened
      const all = intake?.noise.new ?? 0
      return {
        title: sourceName(t, s),
        rows: [
          [t('dashboardKit.flow.tip.newOrReopened', 'New or reopened'), n(v)],
          [
            t('dashboardKit.flow.tip.shareNew', 'Share of new or reopened'),
            `${all > 0 ? Math.round((100 * v) / all) : 0}%`,
          ],
          [t('dashboardKit.flow.tip.received', 'Findings received'), n(s.received)],
        ],
        definition: t(
          'dashboardKit.flow.tip.newDef',
          'Findings this source reported in the period that were new or reopened. Where the rest went is on the Findings received figure. An organization figure.'
        ),
        link: { label: viewReceipts(s.receipts), href: s.drill },
      }
    }
    if (active.startsWith('i:')) {
      const gr = instances.find((x) => `i:${x.key}` === active)
      if (!gr) return null
      return {
        title: toDisplayText(gr.instance.name, 80),
        rows: [
          [t('dashboardKit.flow.tip.received', 'Findings received'), n(gr.received)],
          [t('dashboardKit.flow.tip.assets', 'Assets discovered or updated'), n(gr.assets)],
          ...gr.tools.map((x): [string, string] => [
            x.name,
            n(m === 'assets' ? x.assets : x.received),
          ]),
          [
            t('dashboardKit.flow.tip.lastReceipt', 'Last receipt'),
            formatTimeAgo(gr.last_at, locale),
          ],
        ],
        definition: t(
          'dashboardKit.flow.tip.instanceDef',
          'What this instance sent in the period, over every tool it ran. An organization figure.'
        ),
        link: gr.instance.sensor_href
          ? {
              label: t('dashboardKit.flow.tip.sensorActivity', 'Per-sensor activity'),
              href: gr.instance.sensor_href,
            }
          : undefined,
      }
    }
    if (active.startsWith('p:')) {
      const c = activeClass
      if (!c) return null
      const share = actionableTotal > 0 ? Math.round((100 * c.value) / actionableTotal) : 0
      return {
        title: t('dashboardKit.flow.tip.classTitle', 'Actionable: {class}', { class: c.key ?? '' }),
        rows: [
          [t('dashboardKit.flow.tip.findings', 'Findings'), n(c.value)],
          [t('dashboardKit.flow.tip.share', 'Share of actionable'), `${share}%`],
        ],
        definition: t(
          `dashboardKit.flow.classDef.${c.key}`,
          'Open findings in this priority class, counted now.'
        ),
        link: { label: viewFindings(c.value), href: c.drill },
      }
    }
    if (active.startsWith('o:')) {
      const o = outcomes.find((x) => `o:${x.key}` === active)
      if (!o) return null
      const rows: Array<[string, string]> =
        o.key === 'open'
          ? result.severity.map((r) => [t(`severity.${r.key}`, r.key ?? ''), n(r.value)])
          : [[t('dashboardKit.flow.tip.findings', 'Findings'), n(o.fig.value)]]
      return {
        title: o.label,
        rows,
        definition: t(`dashboardKit.flow.outcomeDef.${o.key}`, ''),
        link: { label: viewFindings(o.fig.value), href: o.fig.drill },
      }
    }
    if (active === 'f:actionable') {
      return {
        title: t('dashboardKit.flow.funnel.actionable', 'Actionable now'),
        rows: [[t('dashboardKit.flow.tip.findings', 'Findings'), n(actionableTotal)]],
        definition: t('dashboardKit.flow.funnelDef.actionable', ''),
        link: { label: viewFindings(actionableTotal), href: result.actionable.drill },
      }
    }
    if (active.startsWith('f:') && intake) {
      const which = active.slice(2) === 'new' ? 'new' : 'received'
      // Both funnel steps show the full reconciliation of what was received.
      return {
        title: t(`dashboardKit.flow.funnel.${which}`, which),
        rows: receivedBreakdown(t, { ...intake.noise, received: intake.totals.received }).map(
          ([label, v]): [string, string] => [label, n(v)]
        ),
        definition: t(`dashboardKit.flow.funnelDef.${which}`, ''),
        link: { label: viewReceipts(intake.totals.receipts), href: intake.drill },
      }
    }
    return null
  })()

  const centreValue = activeClass ? activeClass.value : actionableTotal

  // ---- Sources: a ranked bar list ----
  const sourceRows = sourceRankRows(t, locale, {
    sources,
    instances,
    m,
    g,
    color: (s) => sourceColor.get(s.id),
  })

  const sourcesBlock = (
    <section
      aria-labelledby={`${tipId}-src`}
      className="relative min-w-0 @min-[660px]:col-span-2 @min-[900px]:col-span-1 @min-[900px]:self-start"
      data-testid="flow-sources"
    >
      <h3 id={`${tipId}-src`} className="mb-1 text-xs font-medium text-muted-foreground">
        {t('dashboardKit.flow.sources', 'Sources')}
        <span className="ms-1.5 font-normal">
          {scope === 'organization'
            ? t('dashboardKit.flow.sourcesWindow', 'in {period}', { period: periodLabel })
            : t('dashboardKit.flow.sourcesWindowOrg', 'in {period}, organization figures', {
                period: periodLabel,
              })}
        </span>
      </h3>
      {intake && narrow && (
        <p
          className={cn('flex flex-wrap gap-x-4 text-xs', dimClass(active, lit('funnel')))}
          data-testid="flow-funnel-line"
        >
          <FlowLink
            to={intake.drill}
            className={narrow ? INTAKE_LINK_PHONE : INTAKE_LINK}
            {...bind('f:received')}
          >
            {tCount(
              t,
              'dashboardKit.flow.funnelLine.received',
              '{count} findings received',
              '{count} finding received',
              intake.totals.received,
              { count: n(intake.totals.received) }
            )}
          </FlowLink>
          <FlowLink
            to={intake.drill}
            className={narrow ? INTAKE_LINK_PHONE : INTAKE_LINK}
            {...bind('f:new')}
          >
            {t('dashboardKit.flow.funnelLine.new', '{count} new or reopened', {
              count: n(intake.noise.new),
            })}
          </FlowLink>
        </p>
      )}
      {intake && (
        <div className="mb-1">
          <SourceViewSwitchers
            m={m}
            g={g}
            hasAssets={hasAssets}
            hasInstances={hasInstances}
            setMeasure={setMeasure}
            setGroup={setGroup}
            wired={band === 'wide'}
          />
        </div>
      )}
      {intake && sourceRows.length > 0 ? (
        <RankedBars
          rows={sourceRows}
          limit={narrow ? MAX_SOURCES_PHONE : MAX_SOURCES}
          label={t('dashboardKit.flow.sources', 'Sources')}
          resetKey={`${m}:${g}`}
          // Every source is listed by default, a silent one included: a
          // tool that reported nothing is itself worth seeing.
          zerosOpen
          // The toggle text starts on the cards' left edge; its touch area keeps
          // the padding.
          toggleClassName="-ms-2"
          listClassName="gap-2.5 @min-[660px]:grid-cols-2 @min-[660px]:gap-x-4 @min-[900px]:grid-cols-1"
          zeroLabel={(count) =>
            tCount(
              t,
              'dashboardKit.flow.zeroSources',
              '+{count} sources with nothing in {period}',
              '+{count} source with nothing in {period}',
              count,
              { count, period: periodLabel }
            )
          }
          rowProps={(r) => ({
            className: cn('px-4 py-2.5', FRAMED_FIGURE, dimClass(active, lit(r.key))),
            'data-wire-out': r.key,
            ...bind(r.key),
          })}
        />
      ) : (
        <p className="rounded-lg border border-dashed p-3 text-xs leading-relaxed text-muted-foreground">
          {result.intake_reason_key
            ? t(result.intake_reason_key)
            : t('dashboardKit.flow.noSources', 'No source sent findings in this period.')}
        </p>
      )}
      {intake && (
        <p className="flex flex-wrap gap-x-4 text-xs text-muted-foreground">
          <FlowLink to={intake.drill} className={narrow ? INTAKE_LINK_PHONE : INTAKE_LINK}>
            {t('dashboardKit.flow.stillDetectedLine', '{count} still detected on import', {
              count: n(intake.totals.still_detected),
            })}
          </FlowLink>
          <FlowLink to={intake.drill} className={narrow ? INTAKE_LINK_PHONE : INTAKE_LINK}>
            {t('dashboardKit.flow.removedByRulesLine', '{count} removed by rules', {
              count: n(intake.totals.suppressed),
            })}
          </FlowLink>
        </p>
      )}
    </section>
  )

  // ---- Core ----
  const classTiles = (
    <div className="grid grid-cols-4 gap-1">
      {result.classes.map((c) => {
        const k = `p:${c.key}`
        return (
          <FlowLink
            key={c.key}
            to={c.drill}
            label={t('dashboardKit.flow.classAria', '{class}: {count} actionable findings', {
              class: c.key ?? '',
              count: n(c.value),
            })}
            className={cn(
              'grid min-h-11 content-center justify-items-start px-2 py-1.5',
              FLOW_TILE,
              dimClass(active, lit(k))
            )}
            {...bind(k)}
          >
            <span className="flex items-center gap-1 text-xs text-muted-foreground">
              <span
                className="size-2 rounded-full"
                style={{ background: classColor(c.key) }}
                aria-hidden
              />
              {c.key}
            </span>{' '}
            <span className="tabular-nums text-section">{n(c.value)}</span>
          </FlowLink>
        )
      })}
    </div>
  )

  // ---- Rings: received and new by source, actionable by class ----
  const pctOf = (v: number, total: number) => (total > 0 ? Math.round((100 * v) / total) : 0)
  const rings: Ring[] = [
    ...(intake
      ? [
          {
            id: 'received',
            parts: sources.map((s) => ({
              key: `s:${s.id}`,
              value: s.received,
              color: sourceColor.get(s.id) ?? categoricalVar(-1),
              href: s.drill,
              aria: t(
                'dashboardKit.flow.ring.receivedAria',
                '{name}: {count} findings received, {share}% of received',
                {
                  name: sourceName(t, s),
                  count: n(s.received),
                  share: pctOf(s.received, intake.totals.received),
                }
              ),
            })),
          },
          {
            id: 'new',
            parts: sources.map((s) => {
              const v = s.created + s.reopened
              return {
                key: `n:${s.id}`,
                value: v,
                color: sourceColor.get(s.id) ?? categoricalVar(-1),
                href: s.drill,
                aria: t(
                  'dashboardKit.flow.ring.newAria',
                  '{name}: {count} new or reopened, {share}% of new or reopened',
                  { name: sourceName(t, s), count: n(v), share: pctOf(v, intake.noise.new) }
                ),
              }
            }),
          },
        ]
      : []),
    {
      id: 'actionable',
      parts: result.classes.map((c) => ({
        key: `p:${c.key}`,
        value: c.value,
        color: classColor(c.key),
        href: c.drill,
        aria: t('dashboardKit.flow.arcAria', '{class}: {count} findings, {share}% of actionable', {
          class: c.key ?? '',
          count: n(c.value),
          share: pctOf(c.value, actionableTotal),
        }),
      })),
    },
  ]
  const ringsLabel = intake
    ? t(
        'dashboardKit.flow.ringsLabel',
        'Findings received and new or reopened by source, actionable findings by priority class'
      )
    : t('dashboardKit.flow.ringLabel', 'Actionable findings by priority class')

  const headline = (
    <div
      className={cn('grid w-full gap-2', dimClass(active, lit('ring')))}
      data-k="ring"
      data-testid="flow-headline"
    >
      <div className="flex items-center justify-between gap-3">
        <div className="grid min-w-0 gap-2">
          <FlowLink
            to={result.actionable.drill}
            className="grid w-fit justify-items-start hover:underline"
            {...bind('f:actionable')}
          >
            <span className="text-xs font-medium text-muted-foreground">
              {t('dashboardKit.flow.funnel.actionable', 'Actionable now')}
            </span>{' '}
            <span className="text-figure-lead tabular-nums" data-testid="flow-centre">
              {n(actionableTotal)}
            </span>
          </FlowLink>
          <span className="text-xs text-muted-foreground">
            {t(
              'dashboardKit.flow.headline.caption',
              'Open findings with a priority class, counted now'
            )}
          </span>
        </div>
        {/* The same rings, small: a tap lights a segment and opens its
            tooltip; the figures below stay the links. */}
        <FlowRings
          rings={rings}
          label={ringsLabel}
          active={active}
          lit={lit}
          bind={bind}
          interactive={false}
          className="w-24 shrink-0"
        />
      </div>
      <StackedBar
        parts={result.classes.map((c) => ({
          key: c.key ?? '',
          value: c.value,
          color: classColor(c.key),
        }))}
        className="h-2.5"
        testId="flow-priority-bar"
      />
      {classTiles}
    </div>
  )

  const ring = (
    <FlowRings
      rings={rings}
      label={ringsLabel}
      active={active}
      lit={lit}
      bind={bind}
      onOpen={(href) => router.push(href)}
      wireAnchors
      className={cn('w-[clamp(15rem,min(100%_-_6rem,34cqi),30rem)]', dimClass(active, lit('ring')))}
      centre={
        <FlowLink
          to={activeClass ? activeClass.drill : result.actionable.drill}
          className="grid justify-items-center rounded-full hover:underline"
          {...bind('f:actionable')}
        >
          <span className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground">
            {activeClass?.key ?? t('dashboardKit.flow.funnel.actionable', 'Actionable now')}
          </span>{' '}
          <span
            className={cn(
              'text-[clamp(1.75rem,12cqi,3.5rem)] font-semibold leading-none tracking-tight tabular-nums',
              activeClass && 'text-signal-text'
            )}
            data-testid="flow-centre"
          >
            {n(centreValue)}
          </span>{' '}
          <span className="mt-1.5 text-xs text-muted-foreground">
            {t('dashboardKit.flow.byClass', 'by priority class')}
          </span>
        </FlowLink>
      }
    />
  )

  const funnel = intake && (
    <div
      className={cn(
        'flex flex-wrap items-end justify-center gap-x-3 gap-y-1',
        dimClass(active, lit('funnel'))
      )}
      data-k="funnel"
    >
      <FunnelFigure
        label={t('dashboardKit.flow.funnel.received', 'Findings received')}
        value={n(intake.totals.received)}
        to={intake.drill}
        bind={bind('f:received')}
        ring={0}
      />
      <span className="pb-1 text-muted-foreground" aria-hidden>
        →
      </span>
      <FunnelFigure
        label={t('dashboardKit.flow.funnel.new', 'New or reopened')}
        value={n(intake.noise.new)}
        to={intake.drill}
        bind={bind('f:new')}
        ring={1}
      />
    </div>
  )

  const stages = result.stages && (
    <StageRow stages={result.stages.stages} focus={result.stages.focus ?? null} narrow={narrow} />
  )

  const core = (
    <div className="flex min-w-0 flex-col items-center gap-3">
      {narrow ? (
        headline
      ) : (
        <>
          {funnel}
          {ring}
          <div className="w-full max-w-[26rem]">{classTiles}</div>
          {stages}
        </>
      )}
    </div>
  )

  // ---- Outcomes ----
  const tile = (o: Outcome, className?: string) => {
    const k = `o:${o.key}`
    return (
      <FlowLink
        key={o.key}
        to={o.fig.drill}
        className={cn(
          'grid min-h-11 content-center gap-0.5 px-3 py-2.5 hover:bg-muted/60 focus-visible:bg-muted/60',
          o.key === 'past_sla' ? framedOverdue(o.fig.value > 0) : FRAMED_FIGURE,
          dimClass(active, lit(k)),
          className
        )}
        // A sub-figure (Past SLA, a part of Open) is no outcome of its own:
        // it has no anchor, so no thread comes from the rings to it.
        data-wire-in={o.sub ? undefined : k}
        {...bind(k)}
      >
        <span className="truncate text-xs text-muted-foreground">{o.label}</span>{' '}
        <span
          className={cn(
            'text-xl font-semibold tabular-nums leading-tight',
            o.tone === 'bad' && o.fig.value > 0 && 'text-destructive'
          )}
        >
          {n(o.fig.value)}
        </span>
        {o.key === 'open' && result.open.value > 0 && (
          <StackedBar
            parts={result.severity.map((r) => ({
              key: r.key ?? '',
              value: r.value,
              color: severityColor(r.key),
            }))}
            className="h-[3px] rounded-sm"
          />
        )}
      </FlowLink>
    )
  }

  const outcomesBlock = (
    <section
      aria-labelledby={`${tipId}-out`}
      className="relative min-w-0 @min-[660px]:self-start"
      data-testid="flow-outcomes"
    >
      <h3
        id={`${tipId}-out`}
        // Beside the sources, the same space under both headings puts the
        // first card of the two columns at one height.
        className={cn('text-xs font-medium text-muted-foreground', narrow ? 'mb-2' : 'mb-1')}
      >
        {t('dashboardKit.flow.outcomes', 'Outcomes')}
      </h3>
      {narrow ? (
        <div className="grid gap-1">
          <div className="grid grid-cols-2 gap-2">
            {tile(outcome('past_sla'))}
            {tile(outcome('in_progress'))}
            {tile(outcome('open'), 'col-span-2')}
          </div>
          <p className="mt-1 text-xs text-muted-foreground">
            {t('dashboardKit.flow.closedIn', 'Closed in {period}', { period: periodLabel })}
          </p>
          <div className="grid grid-cols-3 gap-2">
            {tile(outcome('fixed'))}
            {tile(outcome('accepted'))}
            {tile(outcome('false_positive'))}
          </div>
        </div>
      ) : (
        // A box per outcome, its label above its figure (the phone tile).
        <ul className="grid gap-2.5">
          {outcomes.map((o, i) => (
            <li key={o.key}>
              {i === 3 && (
                <p className="mb-0.5 mt-2 text-xs text-muted-foreground">
                  {t('dashboardKit.flow.closedIn', 'Closed in {period}', { period: periodLabel })}
                </p>
              )}
              {tile(o, o.sub ? 'ms-4' : undefined)}
            </li>
          ))}
        </ul>
      )}
    </section>
  )

  // Source wires need the sources beside the core (wide); mid puts them above.
  const wireSources = band === 'wide' ? sourceWireRows : []

  return (
    <div className="@container flex flex-col gap-4">
      <div
        ref={ref}
        className={cn(
          'relative grid gap-5',
          // mid: the core beside the outcomes (core at the left edge, outcomes at
          // the right edge), the sources a row above.
          '@min-[660px]:grid-cols-[clamp(16rem,46cqi,32rem)_clamp(13rem,30cqi,22rem)] @min-[660px]:justify-between @min-[660px]:gap-x-[clamp(2.5rem,7cqi,5rem)]',
          // wide: sources flush with the left edge, outcomes flush with the right
          // edge, both at a reading width; the core takes every pixel between
          // them, its rings grow with it and the wires span what is left.
          '@min-[900px]:grid-cols-[clamp(16rem,24cqi,19rem)_minmax(0,1fr)_clamp(13rem,17cqi,16rem)] @min-[900px]:justify-stretch @min-[900px]:gap-x-3'
        )}
        data-testid="exposure-flow"
        data-band={band}
        data-focusing={active ? '' : undefined}
        {...containerProps}
      >
        {layout && !narrow && (
          <FlowWireLayer width={layout.width} height={layout.height}>
            {wireSources.map((s) => {
              const from = layout.out[s.key]
              const to = layout.in.ring
              if (!from || !to) return null
              const k = `w:${s.key}`
              // Focused, the wire takes its source's colour (one source, one
              // colour: bar, arcs, wire) and is the only wire that glows.
              return (
                <FlowWire
                  key={k}
                  wireKey={k}
                  d={wirePath(from.x, from.y, to.x + 2, to.y)}
                  value={s.received}
                  max={maxSource}
                  health={s.health}
                  focused={lit(k)}
                  focusColor={(s.sourceId && sourceColor.get(s.sourceId)) || 'var(--signal)'}
                  className={dimClass(active, lit(k))}
                />
              )
            })}
            {outcomes
              .filter((o) => !o.sub)
              .map((o) => {
                const from = layout.out.ring
                const to = layout.in[`o:${o.key}`]
                if (!from || !to) return null
                const k = `w:o:${o.key}`
                return (
                  <FlowWire
                    key={k}
                    wireKey={k}
                    d={wirePath(from.x - 2, from.y, to.x, to.y)}
                    value={o.fig.value}
                    max={maxOutcome}
                    health={o.tone === 'bad' && o.fig.value > 0 ? 'bad' : 'neutral'}
                    focused={lit(k)}
                    className={dimClass(active, lit(k))}
                  />
                )
              })}
          </FlowWireLayer>
        )}

        {narrow ? (
          <>
            {core}
            {outcomesBlock}
            {stages}
            {sourcesBlock}
          </>
        ) : (
          <>
            {sourcesBlock}
            {core}
            {outcomesBlock}
          </>
        )}

        <FlowTip id={tipId} content={tip} anchor={anchor} />
      </div>
    </div>
  )
}

function FunnelFigure({
  label,
  value,
  to,
  bind,
  ring,
}: {
  label: string
  value: string
  to: string | null | undefined
  bind: Record<string, unknown>
  /** The ring this figure is split on (0 = outermost): a key glyph beside the label. */
  ring: number
}) {
  return (
    <FlowLink to={to} className="grid justify-items-center hover:underline" {...bind}>
      <span className="inline-flex items-center gap-1 text-xs text-muted-foreground">
        <RingKey index={ring} />
        {label}
      </span>{' '}
      <span className="tabular-nums text-figure">{value}</span>
    </FlowLink>
  )
}

/**
 * Where the flag hangs over its stage. In the wide layout (container 900px,
 * FLOW_WIDE) the strip has a column on each side, so the flag is centred on
 * its stage; the last one from 990px, below that it would run into the
 * outcomes column. Narrower, the first and last stage flags line up with the
 * edge of the tinted surface.
 */
function flagSide(i: number): string {
  const three = i % 3 === 0 ? 'left-1' : i % 3 === 2 ? 'right-1' : 'left-1/2 -translate-x-1/2'
  const five =
    i === 0
      ? '@min-[420px]:left-1 @min-[420px]:right-auto @min-[420px]:translate-x-0'
      : i === 4
        ? '@min-[420px]:left-auto @min-[420px]:right-1 @min-[420px]:translate-x-0'
        : '@min-[420px]:left-1/2 @min-[420px]:right-auto @min-[420px]:-translate-x-1/2'
  const wide =
    i === 4
      ? '@min-[990px]:left-1/2 @min-[990px]:right-auto @min-[990px]:-translate-x-1/2'
      : '@min-[900px]:left-1/2 @min-[900px]:right-auto @min-[900px]:-translate-x-1/2'
  return `${three} ${five} ${wide}`
}

/**
 * The five stages. Each shows its figure with what it measures ("79%
 * scanned"), so a count and a share never read as one unit, and its state as
 * the shared icon set plus words. The stage with the largest gap carries an
 * "Act here" pill instead of a recoloured icon. A phone gets a list (one row
 * per stage, the whole row opens its list); wider cards a row of five.
 */
function StageRow({
  stages,
  focus,
  narrow,
}: {
  stages: Stage[]
  focus: number | null
  narrow: boolean
}) {
  const { t, locale } = useTranslation()
  const stateText = useStageStateText()
  const flagOf = useStageFlag()
  const items = stages.map((s, i) => {
    const name = s.label_key ? t(s.label_key, s.label ?? s.key) : (s.label ?? s.key)
    const value = formatMetric(s.value, s.unit ?? 'count', locale)
    const metric = t(`dashboardKit.flow.stageMetric.${s.key}`, '')
    const state = s.value == null && s.reason_key ? t(s.reason_key) : stateText(s.state)
    const flag = flagOf(s.flag_key).key
    const act = focus === i ? (flag ? t(flag) : t('dashboardKit.stage.actHere', 'Act here')) : null
    // The figure's link reads "{stage}: {value} {metric}, {state}": the
    // words around the visible figure are screen reader text, so the visible
    // label is part of the name in order (label in name).
    const before = t('dashboardKit.flow.stageNameBefore', '{stage}:', { stage: name })
    const after = t('dashboardKit.flow.stageNameAfter', ', {state}', { state })
    return { s, i, name, value, metric, state, act, before, after }
  })
  if (narrow) {
    return (
      <section
        aria-label={t('dashboardKit.flow.stagesLabel', 'CTEM stage health')}
        data-testid="flow-stages"
      >
        <h3 className="mb-1 text-xs font-medium text-muted-foreground">
          {t('dashboardKit.flow.stagesLabel', 'CTEM stage health')}
        </h3>
        <ol className="grid gap-0.5">
          {items.map((x) => (
            <li key={x.s.key} aria-current={x.act ? 'step' : undefined} data-state={x.s.state}>
              {/* The row's words are its name, in reading order. */}
              <FlowLink
                to={x.s.drill}
                className="grid min-h-11 grid-cols-[auto_minmax(0,1fr)_auto] items-center gap-x-2.5 rounded-md px-2 py-1 hover:bg-muted/60 focus-visible:bg-muted/60"
              >
                <StageStateIcon state={x.s.state} className="size-4" />
                <span className="min-w-0">
                  <span className="block truncate text-sm font-medium">{x.name}</span>{' '}
                  <span className="flex flex-wrap items-center gap-x-2 text-xs text-muted-foreground">
                    {x.state}
                    {x.act && (
                      <>
                        {' '}
                        <ActHere label={x.act} className="py-0" />
                      </>
                    )}
                  </span>
                </span>{' '}
                <span className="text-right">
                  <span
                    className={cn(
                      'block text-section tabular-nums',
                      x.s.value == null && 'text-muted-foreground'
                    )}
                  >
                    {x.value}
                  </span>
                  {x.metric && (
                    <>
                      {' '}
                      <span className="block text-xs text-muted-foreground">{x.metric}</span>
                    </>
                  )}
                </span>
              </FlowLink>
            </li>
          ))}
        </ol>
      </section>
    )
  }
  return (
    <ol
      // Five steps in one row from 420 px; three then two rows below (no
      // connecting line then, it would cross the second row).
      className="relative isolate grid w-full max-w-[34rem] grid-cols-3 gap-y-3 pt-4 before:absolute before:inset-x-[10%] before:top-[39px] before:hidden before:h-px before:bg-border @min-[420px]:grid-cols-5 @min-[420px]:before:block"
      aria-label={t('dashboardKit.flow.stagesLabel', 'CTEM stage health')}
      data-testid="flow-stages"
    >
      {items.map((x) => (
        <li
          key={x.s.key}
          // min-w-0: a grid item is otherwise as wide as its longest word
          // run, and a long stage name (vi "Xác định phạm vi" at 1024px) ran
          // over its neighbour. The name wraps between words instead.
          className="relative isolate grid min-w-0 content-start justify-items-center gap-0.5 pt-3 text-center text-xs"
          aria-current={x.act ? 'step' : undefined}
          data-state={x.s.state}
        >
          {/* The focused stage: a quiet surface behind icon, name and figure.
              Decorative and out of the flow, so every stage keeps its height. */}
          {x.act && (
            <span
              aria-hidden
              data-testid="stage-surface"
              className="absolute inset-x-1 -bottom-1 top-0 -z-10 rounded-lg bg-muted"
            />
          )}
          <span
            className={cn(
              'grid size-[22px] place-items-center rounded-full',
              x.act ? 'bg-muted' : 'bg-card'
            )}
            title={x.state}
          >
            <StageStateIcon state={x.s.state} className="size-4" />
          </span>
          <span className="max-w-full text-balance">{x.name}</span>
          <FlowLink
            to={x.s.drill}
            className={cn(
              'inline-grid min-h-11 min-w-11 content-center justify-items-center rounded-md px-1 hover:underline',
              x.s.value == null && 'text-muted-foreground'
            )}
          >
            <span className="sr-only">{`${x.before} `}</span>
            <span className="text-sm font-semibold tabular-nums leading-tight">{x.value}</span>
            {x.metric && (
              <>
                {' '}
                <span className="text-xs text-muted-foreground">{x.metric}</span>
              </>
            )}
            <span className="sr-only">{x.after}</span>
          </FlowLink>
          {x.act && <ActHere label={x.act} floating={flagSide(x.i)} />}
        </li>
      ))}
    </ol>
  )
}

/** The flow as tables: the same figures, each a link. */
function FlowTable({ result }: { result: FlowResult }) {
  const { t, locale } = useTranslation()
  const n = (v: number) => formatCount(v, locale)
  const row = (label: string, fig: FlowFigure) => (
    <tr key={label} className="border-b last:border-0">
      <th scope="row" className="py-1.5 pe-3 text-left font-normal">
        {label}
      </th>
      <td className="py-1.5 text-right tabular-nums">
        <FlowLink to={fig.drill} className="hover:underline">
          {n(fig.value)}
        </FlowLink>
      </td>
    </tr>
  )
  const intake = result.intake
  return (
    <div className="grid gap-4 text-sm md:grid-cols-2">
      {intake && (
        <table className="w-full">
          <caption className="mb-1 text-left text-xs font-medium text-muted-foreground">
            {t('dashboardKit.flow.sources', 'Sources')}
          </caption>
          <tbody>
            {intake.sources.map((s) =>
              row(`${sourceName(t, s)} (${originLabel(t, s.origin)})`, {
                value: s.received,
                drill: s.drill,
              })
            )}
            {row(t('dashboardKit.flow.funnel.received', 'Received'), {
              value: intake.totals.received,
              drill: intake.drill,
            })}
            {row(t('dashboardKit.flow.funnel.new', 'New or reopened'), {
              value: intake.noise.new,
              drill: intake.drill,
            })}
          </tbody>
        </table>
      )}
      <table className="w-full">
        <caption className="mb-1 text-left text-xs font-medium text-muted-foreground">
          {t('dashboardKit.flow.ringLabel', 'Actionable findings by priority class')}
        </caption>
        <tbody>
          {result.classes.map((c) => row(c.key ?? '', c))}
          {row(t('dashboardKit.flow.funnel.actionable', 'Actionable now'), result.actionable)}
        </tbody>
      </table>
      <table className="w-full">
        <caption className="mb-1 text-left text-xs font-medium text-muted-foreground">
          {t('dashboardKit.flow.outcomes', 'Outcomes')}
        </caption>
        <tbody>
          {row(t('dashboardKit.flow.outcome.open', 'Open'), result.open)}
          {result.severity.map((r) => row(t(`severity.${r.key}`, r.key ?? ''), r))}
          {row(t('dashboardKit.flow.outcome.pastSla', 'Past SLA'), result.past_sla)}
          {row(t('dashboardKit.flow.outcome.inProgress', 'In progress'), result.in_progress)}
          {row(t('dashboardKit.flow.outcome.fixed', 'Fixed'), result.fixed)}
          {row(t('dashboardKit.flow.outcome.accepted', 'Accepted'), result.accepted)}
          {row(
            t('dashboardKit.flow.outcome.falsePositive', 'False positive'),
            result.false_positive
          )}
        </tbody>
      </table>
    </div>
  )
}
