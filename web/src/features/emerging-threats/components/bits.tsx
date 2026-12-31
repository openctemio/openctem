'use client'

/** Small pieces shared by the emerging-threat list and detail. */

import Link from '@/components/link'
import { KevBadge } from '@/components/ui/kev-badge'
import { Badge } from '@/components/ui/badge'
import { useTranslation } from '@/context/i18n-provider'
import { formatEpssScore } from '@/lib/epss'
import { formatDate } from '@/lib/app-locale'
import { Meter, type MeterTone } from '@/features/shared/components/meter'
import { Clock, Crown, Eye, Globe, Zap, type LucideIcon } from 'lucide-react'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { RelativeTime } from '@/features/shared/components/relative-time'
import { KeyValueList, type KeyValueItem } from '@/features/shared/components/text-layout'
import { SignalChip } from '@/components/ui/signal-chip'
import { StatusLozenge } from '@/components/ui/status-lozenge'
import {
  CheckCircleGlyph,
  DashedCircleGlyph,
  HalfCircleGlyph,
  RingDotGlyph,
  SlashedCircleGlyph,
  type StatusGlyph,
} from '@/components/ui/status-glyphs'
import type { StatusTone } from '@/lib/status-colors'
import { formatRate } from '@/lib/format-metric'
import type {
  AlertLevel,
  AlertState,
  EmergingThreatSummary,
  EtsBreakdown,
  TimelineEvent,
} from '../types'

/**
 * Alert level as a priority chip (research/247 section 4, research/463 D1):
 * the words say what to do (Act now, This week, Watch); the API values
 * (immediate, digest, listed) name the notification cadence, which the
 * tooltip explains. Act now is the alert tone (bolt icon in red).
 */
const LEVEL_ICON: Record<AlertLevel, LucideIcon> = {
  immediate: Zap,
  digest: Clock,
  listed: Eye,
}

export function LevelBadge({ level }: { level: AlertLevel }) {
  const { t } = useTranslation()
  return (
    <SignalChip
      // A chip slot (`-chip`): a phone card gives it the whole line rather
      // than cut "Xử lý ngay" at the half line.
      slot="alert-level-chip"
      icon={LEVEL_ICON[level] ?? Eye}
      tone={level === 'immediate' ? 'alert' : 'neutral'}
      data-level={level}
      title={t(`emergingThreats.levelHint.${level}`, '')}
    >
      {t(`emergingThreats.level.${level}`, level)}
    </SignalChip>
  )
}

/** Alert state on the shared workflow tones (research/247 section 4). */
export const ALERT_STATE_TONE: Record<AlertState, { tone: StatusTone; icon: StatusGlyph }> = {
  new: { tone: 'triage', icon: DashedCircleGlyph },
  acknowledged: { tone: 'open', icon: RingDotGlyph },
  remediating: { tone: 'progress', icon: HalfCircleGlyph },
  resolved: { tone: 'resolved', icon: CheckCircleGlyph },
  not_affected: { tone: 'closed', icon: SlashedCircleGlyph },
}

export function StateBadge({ state }: { state: AlertState }) {
  const { t } = useTranslation()
  const cfg = ALERT_STATE_TONE[state] ?? { tone: 'closed' as const, icon: SlashedCircleGlyph }
  return (
    <StatusLozenge
      tone={cfg.tone}
      icon={cfg.icon}
      value={state}
      label={t(`emergingThreats.state.${state}`, state)}
    />
  )
}

/** Since when the organization knows of the threat, and when it closed. */
export function KnownSince({ alert }: { alert: EmergingThreatSummary }) {
  const { t } = useTranslation()
  const day = (at: string) => formatDate(new Date(at))
  return (
    <span data-slot="known-since">
      {alert.closed_at
        ? t('emergingThreats.knownUntil', undefined, {
            from: day(alert.created_at),
            to: day(alert.closed_at),
          })
        : t('emergingThreats.knownSince', undefined, { date: day(alert.created_at) })}
    </span>
  )
}

/**
 * Why a closed threat closed, in words: the reason the server recorded, or
 * the reason a person gave for "not affected".
 */
export function CloseReason({ alert }: { alert: EmergingThreatSummary }) {
  const { t } = useTranslation()
  const { state, state_reason: reason } = alert
  if (state === 'not_affected') {
    return (
      <span>
        {t('emergingThreats.state.not_affected')}
        {reason && `: ${t(`emergingThreats.notAffected.reasons.${reason}`, reason)}`}
      </span>
    )
  }
  return (
    <span>
      {reason
        ? t(`emergingThreats.closedReason.${reason}`, reason)
        : t('emergingThreats.state.resolved')}
    </span>
  )
}

function etsTone(ets: number): MeterTone {
  if (ets >= 75) return 'destructive'
  if (ets >= 50) return 'warning'
  return 'default'
}

/** The score as a number with a thin bar under it. */
export function EtsCell({ ets }: { ets: number }) {
  const { t } = useTranslation()
  return (
    <div className="w-20">
      <span className="text-sm font-semibold tabular-nums">{Math.round(ets)}</span>
      <Meter
        value={ets}
        max={100}
        tone={etsTone(ets)}
        label={t('emergingThreats.ets.meter', undefined, { n: Math.round(ets) })}
        className="mt-1"
      />
    </div>
  )
}

export const ETS_PARTS = ['exploitation', 'severity', 'exposure', 'freshness'] as const

/**
 * The most points each part can give (pkg/domain/threatalert Score):
 * exploitation 40 plus 5 for ransomware use, severity 20 plus 5 for a
 * network attack with no privileges or user action, exposure 30 for an
 * internet-facing crown jewel, freshness 10 for an event in the last 72 hours.
 */
export const ETS_PART_MAX: Record<(typeof ETS_PARTS)[number], number> = {
  exploitation: 45,
  severity: 25,
  exposure: 30,
  freshness: 10,
}

/** The points of the four parts before the confidence multiplier. */
export function etsPoints(b: EtsBreakdown): number {
  return ETS_PARTS.reduce((sum, k) => sum + b[k], 0)
}

/**
 * The breakdown when it explains the score ets, else null. It mirrors the
 * server's rule (pkg/domain/threatalert Breakdown.Explains): no part below
 * zero, a confidence in (0, 1], and the points times the confidence,
 * rounded and capped at 100, equal to the total and to ets. The page never
 * shows a total next to parts that do not give it.
 */
export function explainedParts(
  ets: number,
  b: EtsBreakdown | null | undefined
): EtsBreakdown | null {
  if (!b) return null
  if (ETS_PARTS.some((k) => !Number.isFinite(b[k]) || b[k] < 0)) return null
  if (!(b.confidence > 0 && b.confidence <= 1)) return null
  const total = Math.min(100, Math.round(etsPoints(b) * b.confidence))
  return total === b.total && total === ets ? b : null
}

/**
 * The score in plain words: whether every point counts (the affected
 * version is confirmed) or only a share of them (the match is not certain),
 * and how the points become the score.
 */
function etsSentence(t: ReturnType<typeof useTranslation>['t'], b: EtsBreakdown): string | null {
  const sum = etsPoints(b)
  if (b.confidence < 1) {
    return t('emergingThreats.breakdown.scaled', undefined, {
      percent: formatRate(b.confidence),
      sum,
      confidence: Number(b.confidence.toFixed(2)),
      total: b.total,
    })
  }
  return sum > 100 ? t('emergingThreats.breakdown.capped') : null
}

/**
 * Why the score is what it is, using the width it has: one row per part
 * (label, a bar of its points against the most it can give, the points),
 * then the total on a closing line. The confidence multiplier and the sentence
 * that explains it show only when it lowers the score. Parts that do not give
 * the score (never recorded) are not shown: a note says so instead.
 */
export function EtsBreakdownBars({
  ets,
  breakdown: raw,
}: {
  ets: number
  breakdown: EtsBreakdown | null
}) {
  const { t } = useTranslation()
  const breakdown = explainedParts(ets, raw)
  if (!breakdown) {
    return (
      <p className="text-sm text-muted-foreground" data-slot="ets-breakdown-unrecorded">
        {t('emergingThreats.breakdown.unrecorded')}
      </p>
    )
  }
  const sentence = etsSentence(t, breakdown)
  return (
    <div className="space-y-2" data-slot="ets-breakdown">
      {/* A bar chart, not a key-value list: each row is a labelled meter
          (its accessible name carries the part, its points and the most it
          can give), with the points beside it for sighted readers. */}
      <ul className="grid grid-cols-[auto_minmax(0,1fr)_auto] items-center gap-x-3 gap-y-2 text-sm">
        {ETS_PARTS.map((k) => {
          const label = t(`emergingThreats.breakdown.${k}`)
          return (
            <li key={k} className="contents">
              <span className="text-muted-foreground" aria-hidden>
                {label}
              </span>
              <Meter
                value={breakdown[k]}
                max={ETS_PART_MAX[k]}
                label={t('emergingThreats.breakdown.meter', undefined, {
                  part: label,
                  n: breakdown[k],
                  max: ETS_PART_MAX[k],
                })}
              />
              <span className="text-end tabular-nums" aria-hidden>
                {breakdown[k]}
              </span>
            </li>
          )
        })}
      </ul>
      <p className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1 border-t pt-2 text-sm">
        {breakdown.confidence < 1 && (
          <span className="flex items-baseline gap-2">
            <span className="text-muted-foreground">
              {t('emergingThreats.breakdown.confidence')}
            </span>
            <span className="tabular-nums">
              {t('emergingThreats.breakdown.multiplier', undefined, {
                value: Number(breakdown.confidence.toFixed(2)),
              })}
            </span>
          </span>
        )}
        <span className="ms-auto flex items-baseline gap-2">
          <span className="font-medium">{t('emergingThreats.breakdown.total')}</span>
          <span className="font-semibold tabular-nums">{breakdown.total}</span>
        </span>
      </p>
      {sentence && (
        <p className="text-meta text-muted-foreground" data-slot="ets-sentence">
          {sentence}
        </p>
      )}
    </div>
  )
}

/** The parts of the score as label/value rows (tooltip); explainedParts only. */
function EtsBreakdownList({ breakdown }: { breakdown: EtsBreakdown }) {
  const { t } = useTranslation()
  const items: KeyValueItem[] = [
    ...ETS_PARTS.map((k) => ({
      key: k,
      label: t(`emergingThreats.breakdown.${k}`),
      value: <span className="tabular-nums">{breakdown[k]}</span>,
    })),
    {
      key: 'confidence',
      label: t('emergingThreats.breakdown.confidence'),
      value: (
        <span className="tabular-nums">
          {t('emergingThreats.breakdown.multiplier', undefined, {
            value: Number(breakdown.confidence.toFixed(2)),
          })}
        </span>
      ),
    },
    {
      key: 'total',
      label: t('emergingThreats.breakdown.total'),
      value: <span className="font-semibold tabular-nums">{breakdown.total}</span>,
    },
  ]
  return (
    <>
      <KeyValueList items={items} />
      <p className="mt-1 text-meta text-muted-foreground">{etsSentence(t, breakdown)}</p>
    </>
  )
}

/** The score on one line (number and a short meter); hover shows why. */
export function ScoreCell({
  ets,
  breakdown: raw,
}: {
  ets: number
  breakdown?: EtsBreakdown | null
}) {
  const { t } = useTranslation()
  const n = Math.round(ets)
  const body = (
    <span className="inline-flex items-center gap-2" data-slot="ets-score">
      <span className="w-6 text-sm font-semibold tabular-nums">{n}</span>
      <Meter
        value={ets}
        max={100}
        tone={etsTone(ets)}
        label={t('emergingThreats.ets.meter', undefined, { n })}
        className="w-12"
      />
    </span>
  )
  // No tooltip of parts that do not give the score.
  const breakdown = explainedParts(ets, raw)
  if (!breakdown) return body
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <button
          type="button"
          className="cursor-help rounded-sm"
          aria-label={t('emergingThreats.ets.meter', undefined, { n })}
        >
          {body}
        </button>
      </TooltipTrigger>
      <TooltipContent className="w-56">
        <p className="mb-1 font-medium">{t('emergingThreats.score.why')}</p>
        <EtsBreakdownList breakdown={breakdown} />
      </TooltipContent>
    </Tooltip>
  )
}

/** An EPSS score as a whole percent; under one percent says so, never "0%". */
export function epssPercent(epss: number): string {
  return epss < 0.01 ? '<1%' : formatEpssScore(epss, 0)
}

/**
 * KEV, ransomware and EPSS of a vulnerability (research/463 D5). Known
 * exploited outranks a probability: with KEV the EPSS figure moves to the
 * tooltip; without it the figure shows as "EPSS N%" and the tooltip explains it.
 */
export function ExploitBadges({
  inKev,
  ransomware,
  epss,
}: {
  inKev: boolean
  ransomware: boolean
  epss: number | null
}) {
  const { t } = useTranslation()
  const epssText = epss == null ? null : epssPercent(epss)
  const hint = [
    inKev ? t('emergingThreats.exploit.kevHint') : null,
    epssText ? t('emergingThreats.exploit.epssHint', undefined, { value: epssText }) : null,
  ]
    .filter(Boolean)
    .join(' ')
  if (!inKev && !ransomware && epssText == null) {
    return (
      <span
        className="text-sm text-muted-foreground"
        aria-label={t('emergingThreats.exploit.none')}
      >
        —
      </span>
    )
  }
  return (
    <span className="flex flex-nowrap items-center gap-1" title={hint || undefined}>
      {inKev && <KevBadge label={t('emergingThreats.exploit.kev')} />}
      {ransomware && <Badge variant="destructive">{t('emergingThreats.exploit.ransomware')}</Badge>}
      {!inKev && epssText != null && (
        <Badge variant="outline" className="whitespace-nowrap tabular-nums">
          {t('emergingThreats.exploit.epss', undefined, { value: epssText })}
        </Badge>
      )}
    </span>
  )
}

export interface HostTierCounts {
  confirmed: number
  likely: number
  possible: number
}

const HOST_TIERS = ['confirmed', 'likely', 'possible'] as const

/**
 * The host counts in words, zero tiers left out: "3 hosts confirmed",
 * "+1 likely", "+2 possibly affected". The first tier named carries the word
 * "host"; messages and digests say the same (the API's HostCounts.Sentence).
 */
export function hostTierParts(
  t: ReturnType<typeof useTranslation>['t'],
  counts: HostTierCounts
): { tier: (typeof HOST_TIERS)[number]; text: string }[] {
  const out: { tier: (typeof HOST_TIERS)[number]; text: string }[] = []
  for (const tier of HOST_TIERS) {
    const n = counts[tier]
    if (!(n > 0)) continue
    const key =
      out.length === 0
        ? `emergingThreats.affected.first.${tier}${n === 1 ? 'One' : ''}`
        : `emergingThreats.affected.more.${tier}`
    out.push({ tier, text: t(key, undefined, { n }) })
  }
  return out
}

/**
 * Affected hosts in words, zeros left out; the tooltip spells every number.
 * A host that serves several ports is one host.
 */
export function AffectedCell({
  confirmed,
  likely,
  possible,
  internet,
  critical,
}: HostTierCounts & {
  internet: number
  critical: number
}) {
  const { t } = useTranslation()
  const full = t('emergingThreats.affected.summary', undefined, {
    confirmed,
    likely,
    possible,
    internet,
    critical,
  })
  // The surest hosts in words and the others as one figure: the cell stays on
  // one line in a full table.
  const tiers = HOST_TIERS.filter((k) => ({ confirmed, likely, possible })[k] > 0)
  const first = tiers[0]
  const rest = { confirmed: likely + possible, likely: possible, possible: 0 }[first ?? 'possible']
  return (
    <span
      className="inline-flex flex-wrap items-center gap-x-3 gap-y-0.5 text-sm tabular-nums"
      title={full}
      aria-label={full}
      data-slot="affected-cell"
    >
      {first && (
        <span
          aria-hidden
          data-tier={first}
          className={
            first === 'confirmed'
              ? 'whitespace-nowrap font-medium'
              : 'whitespace-nowrap text-muted-foreground'
          }
        >
          {t(`emergingThreats.affected.short.${first}`, undefined, {
            n: { confirmed, likely, possible }[first],
          })}
        </span>
      )}
      {rest > 0 && (
        <span aria-hidden data-tier="rest" className="whitespace-nowrap text-muted-foreground">
          {t('emergingThreats.affected.more.unsure', undefined, { n: rest })}
        </span>
      )}
      {(internet > 0 || critical > 0) && (
        <span aria-hidden className="inline-flex items-center gap-1.5 text-muted-foreground">
          {internet > 0 && <Globe className="size-3.5" />}
          {critical > 0 && <Crown className="size-3.5" />}
        </span>
      )}
    </span>
  )
}

/** CVE id (link) over the in-scope product, never the id twice (research/463 D4). */
export function ThreatCell({
  alert,
}: {
  alert: Pick<EmergingThreatSummary, 'id' | 'vuln_id' | 'product' | 'product_count'>
}) {
  const { t } = useTranslation()
  const more = Math.max(0, (alert.product_count ?? 0) - 1)
  return (
    // One line: the list is one compact row per threat (32 px), and a
    // second line pressed the text against the row's lines.
    <div className="flex min-w-0 max-w-md items-baseline gap-2">
      <Link
        href={`/emerging-threats/${alert.id}`}
        className="shrink-0 font-mono text-sm font-medium hover:underline"
        onClick={(e) => e.stopPropagation()}
      >
        {alert.vuln_id}
      </Link>
      {alert.product ? (
        <span className="flex min-w-0 items-baseline gap-1.5 text-sm text-muted-foreground">
          <span data-cut-tooltip="" title={alert.product} className="truncate">
            {alert.product}
          </span>
          {more > 0 && (
            <span
              className="shrink-0 tabular-nums"
              title={t('emergingThreats.threat.moreProductsHint', undefined, { n: more })}
            >
              {t('emergingThreats.threat.moreProducts', undefined, { n: more })}
            </span>
          )}
        </span>
      ) : null}
    </div>
  )
}

/** The last change as one short phrase and a relative time; the detail is the tooltip. */
export function LastChangeCell({ kind, at }: { kind: string; at: string | null }) {
  const { t } = useTranslation()
  const long = useEventKindLabel()
  if (!kind && !at) return <span className="text-sm text-muted-foreground">—</span>
  const short = kind
    ? KNOWN_KINDS.includes(kind)
      ? t(`emergingThreats.eventShort.${kind}`)
      : kind.replace(/_/g, ' ')
    : ''
  return (
    <span
      className="inline-flex items-baseline gap-2 whitespace-nowrap text-sm"
      title={kind ? long(kind) : undefined}
    >
      {short && <span>{short}</span>}
      <RelativeTime date={at} className="text-muted-foreground" />
    </span>
  )
}

const KNOWN_KINDS = [
  'published',
  'ranges_added',
  'ranges_widened',
  'severity_up',
  'kev_added',
  'ssvc_raised',
  'epss_crossed',
  'rejected',
  'unrejected',
  'kev_removed',
  'severity_down',
  'epss_dropped',
]

const str = (v: unknown): string | null =>
  typeof v === 'string' && v ? v : typeof v === 'number' ? String(v) : null

/** The translated name of an event kind; an unknown kind shows as it is. */
export function useEventKindLabel() {
  const { t } = useTranslation()
  return (kind: string): string =>
    KNOWN_KINDS.includes(kind) ? t(`emergingThreats.event.${kind}`) : kind.replace(/_/g, ' ')
}

/** A short readable line for an event's `detail`, or null when there is nothing to add. */
export function useEventDetail() {
  const { t } = useTranslation()
  return (ev: TimelineEvent): string | null => {
    const d = ev.detail ?? {}
    switch (ev.kind) {
      case 'severity_up':
      case 'severity_down': {
        const from = str(d.from)
        const to = str(d.to)
        if (from && to) return t('emergingThreats.eventDetail.severity', undefined, { from, to })
        return to ?? null
      }
      case 'epss_crossed':
      case 'epss_dropped': {
        const v = typeof d.epss === 'number' ? d.epss : typeof d.value === 'number' ? d.value : null
        return v == null
          ? null
          : t('emergingThreats.eventDetail.epss', undefined, { value: formatEpssScore(v, 1) })
      }
      case 'kev_added': {
        const date = str(d.date_added) ?? str(d.kev_date_added)
        return date ? t('emergingThreats.eventDetail.kev', undefined, { date }) : null
      }
      case 'published':
      case 'ranges_added': {
        const n = typeof d.products === 'number' ? d.products : null
        return n ? t('emergingThreats.eventDetail.products', undefined, { count: String(n) }) : null
      }
      case 'ranges_widened': {
        const n = typeof d.products_added === 'number' ? d.products_added : 0
        return n > 0
          ? t('emergingThreats.eventDetail.productsAdded', undefined, { count: String(n) })
          : t('emergingThreats.eventDetail.moreRanges')
      }
      default:
        return null
    }
  }
}
