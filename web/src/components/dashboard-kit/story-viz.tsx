'use client'

/**
 * The dashboard's story widgets (api docs/architecture/dashboards.md, "Story
 * widgets"): the key figures, the levers and the weekly brief. Every figure
 * comes from the dashboard's snapshot; every number that has a list opens
 * it. No accent stripes: state is carried by the number's own colour, a chip
 * or the text.
 */

import type { ReactNode } from 'react'
import Link from '@/components/link'
import { SignalChip } from '@/components/ui/signal-chip'
import { useTranslation } from '@/context/i18n-provider'
import { formatCount, formatMetric } from '@/lib/format-metric'
import { safeHref, safeInternalHref } from '@/lib/safe-href'
import { cn } from '@/lib/utils'
import { EmptyState } from '@/features/shared/components/empty-state'
import { changeOf } from './compare'
import { framedOverdue } from './framed-figure'
import { DeltaText } from './viz-parts'
import { useFlowParts } from './series-viz'
import type { BriefChip, BriefResult, KpisResult, KpiTile, LeverRow, LeversResult } from './types'

/** Where a figure leads, or a plain box when it has no list. */
function FigureLink({
  to,
  children,
  ...props
}: {
  to: string | null | undefined
  children: ReactNode
  className?: string
  title?: string
  'data-slot'?: string
  'data-state'?: string
}) {
  const figureHref = safeInternalHref(to)
  if (!figureHref) return <div {...props}>{children}</div>
  return (
    <Link
      href={figureHref}
      {...props}
      className={cn('focus-visible:outline-2 focus-visible:outline-offset-2', props.className)}
    >
      {children}
    </Link>
  )
}

const PART_COLOR: Record<string, string> = {
  P0: 'var(--viz-prio-0)',
  P1: 'var(--viz-prio-1)',
}

function partOf(tile: KpiTile, key: string) {
  return tile.parts?.find((p) => p.key === key)
}

/** The leading figure: its value, one split bar and a link per part. */
function KeyLead({ tile }: { tile: KpiTile }) {
  const { t, locale } = useTranslation()
  const parts = tile.parts ?? []
  return (
    <div
      data-slot="key-lead"
      className="flex min-w-0 flex-col gap-2.5 @min-[880px]:w-72 @min-[880px]:shrink-0"
    >
      <FigureLink
        to={tile.href}
        title={t(`dashboardKit.kpi.${tile.key}Definition`, '')}
        className="flex flex-col rounded-sm"
      >
        <span className="text-data text-muted-foreground">
          {t(`dashboardKit.kpi.${tile.key}`, tile.key)}
        </span>
        <span className="flex flex-wrap items-end justify-between gap-x-3">
          <span className="text-figure-lead tabular-nums">
            {formatMetric(tile.value, tile.unit, locale)}
          </span>
          <DeltaText
            delta={changeOf(tile.value, tile.previous)}
            unit={tile.unit}
            polarity={tile.polarity}
          />
        </span>
      </FigureLink>
      <div className="flex h-2 gap-0.5" aria-hidden>
        {parts
          .filter((p) => p.value > 0)
          .map((p) => (
            <span
              key={p.key}
              data-slot="split-segment"
              className="min-w-1 basis-0 rounded-full"
              style={{ flexGrow: p.value, backgroundColor: PART_COLOR[p.key] }}
            />
          ))}
      </div>
      <ul className="flex flex-wrap gap-x-4 text-data">
        {parts.map((p) => (
          <li key={p.key}>
            <FigureLink to={p.href} className="flex items-center gap-1.5 rounded-sm">
              <span
                className="size-2 rounded-full"
                style={{ backgroundColor: PART_COLOR[p.key] }}
                aria-hidden
              />
              <span className="text-muted-foreground">{p.key}</span>{' '}
              <span className="font-semibold tabular-nums">{formatCount(p.value, locale)}</span>
            </FigureLink>
          </li>
        ))}
      </ul>
    </div>
  )
}

/** One framed figure. Past SLA is a count and takes the overdue frame above 0. */
function KeyFigure({ tile }: { tile: KpiTile }) {
  const { t, locale } = useTranslation()
  const breached = tile.measured ? partOf(tile, 'breached') : undefined
  const uncovered = partOf(tile, 'uncovered')
  const overdue = (breached?.value ?? 0) > 0
  const key = breached ? 'sla_breached' : tile.key

  let value: string
  let sub: ReactNode
  if (!tile.measured) {
    value = t('dashboardKit.kpi.notMeasured', 'Not measured')
    sub = tile.reason_key ? t(tile.reason_key) : null
  } else if (breached) {
    value = formatCount(breached.value, locale)
    sub = t('dashboardKit.kpi.stillWithinSla', '{pct} still within SLA', {
      pct: formatMetric(tile.value, tile.unit, locale),
    })
  } else {
    value = formatMetric(tile.value, tile.unit, locale)
    sub =
      uncovered && uncovered.value > 0 ? (
        t('dashboardKit.kpi.notScanned', '{count} not scanned in 30 days', {
          count: formatCount(uncovered.value, locale),
        })
      ) : (
        <DeltaText
          delta={changeOf(tile.value, tile.previous)}
          unit={tile.unit}
          polarity={tile.polarity}
        />
      )
  }

  return (
    <FigureLink
      to={tile.measured ? (breached ? breached.href : tile.href) : null}
      title={t(`dashboardKit.kpi.${key}Definition`, '')}
      data-slot="key-figure"
      data-state={tile.measured ? undefined : 'not-measured'}
      className={cn(
        framedOverdue(overdue),
        'flex h-full min-w-0 flex-col gap-0.5 bg-background px-3.5 py-3'
      )}
    >
      <span className="text-data text-muted-foreground">
        {t(`dashboardKit.kpi.${key}`, tile.key)}
      </span>
      <span
        className={cn(
          tile.measured ? 'text-figure tabular-nums' : 'text-data font-medium',
          overdue && 'text-destructive'
        )}
      >
        {value}
      </span>
      {sub ? <div className="text-xs text-muted-foreground">{sub}</div> : null}
    </FigureLink>
  )
}

/**
 * The key figures of a dashboard: the first one leads when it is made of
 * parts, the others stand in the logo corners. Without a split every figure is
 * framed alike. Past SLA comes before the other framed figures.
 */
export function KpiStripViz({ result }: { result: KpisResult }) {
  const [first, ...rest] = result.tiles
  const lead = first?.measured && (first.parts?.length ?? 0) >= 2 ? first : null
  const framed = lead ? rest : result.tiles
  const ordered = [...framed].sort(
    (a, b) => Number(Boolean(partOf(b, 'breached'))) - Number(Boolean(partOf(a, 'breached')))
  )
  return (
    <div className="@container">
      <div className="flex flex-col gap-4 @min-[880px]:flex-row">
        {lead ? <KeyLead tile={lead} /> : null}
        {ordered.length > 0 ? (
          <ul className="grid min-w-0 flex-1 grid-cols-2 gap-2 @min-[560px]:grid-cols-[repeat(auto-fit,minmax(9rem,1fr))] [&>li:first-child:nth-last-child(odd)]:col-span-2 @min-[560px]:[&>li:first-child:nth-last-child(odd)]:col-span-1">
            {ordered.map((tile) => (
              <li key={tile.key} className="min-w-0">
                <KeyFigure tile={tile} />
              </li>
            ))}
          </ul>
        ) : null}
      </div>
    </div>
  )
}

/** The plain-words sentence of a lever (shared by the levers and the brief). */
export function useLeverSentence() {
  const { t, locale } = useTranslation()
  return (l: LeverRow): string => {
    const before = formatMetric(l.effect.before, l.effect.unit, locale)
    const after = formatMetric(l.effect.after, l.effect.unit, locale)
    switch (l.kind) {
      case 'kev_open':
        return l.effect.metric === 'intel.kev_open'
          ? t(
              'dashboardKit.levers.kevOpenNoPriority',
              '{count, plural, one {# known-exploited finding is} other {# known-exploited findings are}} open; fixing them takes KEV open from {before} to {after}.',
              { count: l.count, before, after }
            )
          : t(
              'dashboardKit.levers.kevOpen',
              '{count, plural, one {# known-exploited finding is} other {# known-exploited findings are}} open; fixing them cuts P0–P1 open from {before} to {after}.',
              { count: l.count, before, after }
            )
      case 'sla_breached':
        return t(
          'dashboardKit.levers.slaBreached',
          '{count, plural, one {# P0–P1 finding is} other {# P0–P1 findings are}} past the SLA; fixing them lifts within SLA from {before} to {after}.',
          { count: l.count, before, after }
        )
      case 'one_fix':
        return t(
          'dashboardKit.levers.oneFix',
          '{title} closes {count, plural, one {# finding} other {# findings}} on {assets, plural, one {# asset} other {# assets}}; P0–P1 open goes from {before} to {after}.',
          { title: l.title ?? '', count: l.count, assets: l.assets ?? 0, before, after }
        )
      case 'blind_spot':
        return t(
          'dashboardKit.levers.blindSpot',
          '{count, plural, one {# tracked asset has} other {# tracked assets have}} no successful scan in the coverage window; covering them takes coverage from {before} to {after}.',
          { count: l.count, before, after }
        )
      default:
        return ''
    }
  }
}

/** The actions that would most reduce exposure, each with its exact effect. */
export function LeversViz({ result }: { result: LeversResult }) {
  const { t, locale } = useTranslation()
  const sentence = useLeverSentence()
  if (result.levers.length === 0) {
    return (
      <EmptyState
        card={false}
        title={t('dashboardKit.levers.noneTitle', 'Nothing stands out')}
        description={t(
          'dashboardKit.levers.noneHint',
          'No known-exploited, past-SLA or single-fix work in this scope.'
        )}
      />
    )
  }
  return (
    <ol
      className={cn(
        'grid divide-y sm:divide-x sm:divide-y-0',
        result.levers.length === 1 && 'sm:grid-cols-1',
        result.levers.length === 2 && 'sm:grid-cols-2',
        result.levers.length >= 3 && 'sm:grid-cols-3'
      )}
      aria-label={t('dashboardKit.levers.label', 'Levers')}
    >
      {result.levers.map((l, i) => {
        const before = formatMetric(l.effect.before, l.effect.unit, locale)
        const after = formatMetric(l.effect.after, l.effect.unit, locale)
        const leverHref = safeHref(l.href)
        return (
          <li
            key={`${l.kind}-${i}`}
            data-slot="lever"
            className="flex min-w-0 flex-col gap-1 py-3 first:pt-0 last:pb-0 sm:px-4 sm:py-0 sm:first:ps-0 sm:last:pe-0"
          >
            <span className="text-xs text-muted-foreground">
              {t(`dashboardKit.levers.kind.${l.kind}`, l.kind)}
            </span>
            <span
              className="text-kpi tabular-nums"
              aria-label={t('dashboardKit.levers.effect', 'From {before} to {after}', {
                before,
                after,
              })}
            >
              {before} → {after}
            </span>
            <p className="text-sm leading-relaxed">{sentence(l)}</p>
            {leverHref && (
              <Link
                href={leverHref}
                className="mt-auto text-xs font-medium text-primary hover:underline"
              >
                {t('dashboardKit.levers.open', 'Open the list ({count})', {
                  count: formatCount(l.count, locale),
                })}
              </Link>
            )}
          </li>
        )
      })}
    </ol>
  )
}

function Chip({ chip }: { chip: BriefChip }) {
  const { t, locale } = useTranslation()
  const body = (
    <SignalChip>
      {t(`dashboardKit.brief.chip.${chip.key}`, chip.key)} {formatCount(chip.value, locale)}
    </SignalChip>
  )
  const href = safeHref(chip.href)
  return href ? (
    <Link href={href} className="rounded-md hover:underline">
      {body}
    </Link>
  ) : (
    body
  )
}

/** "Open exposure grew this week: 0 found, 0 fixed, 5 reopened." */
function WeekChange({ item }: { item: BriefResult['items'][number] }) {
  const { t } = useTranslation()
  const n = (key: string) => item.chips.find((c) => c.key === key)?.value ?? 0
  const f = {
    opened: n('opened'),
    fixed: n('fixed'),
    reopened: n('reopened'),
    held: n('held'),
    released: n('released'),
  }
  const parts = useFlowParts({
    ...f,
    net: f.opened + f.reopened + f.released - f.fixed - f.held - n('closed_otherwise'),
  })
  return t(
    `dashboardKit.brief.change.${item.variant ?? 'flat'}`,
    'Open exposure this week: {parts}.',
    { parts: parts.text }
  )
}

/** The weekly brief: deterministic sentences, each followed by its figures. */
export function BriefViz({ result }: { result: BriefResult }) {
  const { t } = useTranslation()
  const sentence = useLeverSentence()
  const n = (key: string, item: BriefResult['items'][number]) =>
    item.chips.find((c) => c.key === key)?.value ?? 0
  const items = result.items.length > 0 ? result.items : [{ kind: 'quiet' as const, chips: [] }]
  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3">
      <ol className="flex list-decimal flex-col gap-2.5 ps-5 text-sm leading-relaxed">
        {items.map((it, i) => {
          let text: ReactNode = ''
          switch (it.kind) {
            case 'change':
              text = <WeekChange item={it} />
              break
            case 'lever':
              text = it.lever
                ? t('dashboardKit.brief.lever', 'Biggest lever: {sentence}', {
                    sentence: sentence(it.lever),
                  })
                : ''
              break
            case 'sla_due':
              text = t(
                'dashboardKit.brief.slaDue',
                '{due, plural, one {# P0–P2 finding reaches} other {# P0–P2 findings reach}} the SLA soon, and {past} are past it.',
                { due: n('due_soon', it), past: n('past_sla', it) }
              )
              break
            case 'kev':
              text = t(
                'dashboardKit.brief.kev',
                '{count, plural, one {# known-exploited finding is} other {# known-exploited findings are}} open.',
                { count: n('kev_open', it) }
              )
              break
            default:
              text = t(
                'dashboardKit.brief.quiet',
                'Nothing changed this week that needs attention.'
              )
          }
          return (
            <li key={`${it.kind}-${i}`} data-slot="brief-item">
              <span>{text}</span>
              {it.chips.length > 0 && (
                <span className="ms-1 inline-flex flex-wrap gap-1.5 align-middle">
                  {it.chips.map((c) => (
                    <Chip key={c.key} chip={c} />
                  ))}
                </span>
              )}
            </li>
          )
        })}
      </ol>
      <p className="mt-auto text-xs text-muted-foreground">
        {t(
          'dashboardKit.brief.footer',
          'The last 7 days, built from this dashboard’s snapshot with fixed sentences; no AI involved.'
        )}
      </p>
    </div>
  )
}
