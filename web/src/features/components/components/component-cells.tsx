'use client'

/**
 * Small cells shared by the components list, detail and graph: ecosystem,
 * open findings by severity, KEV, fix, licenses, relationship and scope.
 */

import { ChipList, type ChipListItem } from '@/features/assets/components/service-cells'
import { KevBadge } from '@/components/ui/kev-badge'
import { SignalChip } from '@/components/ui/signal-chip'
import { CheckCircle2, Scale } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { useTranslation } from '@/context/i18n-provider'
import { SEVERITY_LEVELS } from '@/lib/severity'
import { SEVERITY_DOT_COLORS } from '@/lib/severity-colors'
import { cn } from '@/lib/utils'
import type { DependencyScope, Relationship, SeverityCounts } from '../api/types'

/** The severities findings are counted under (info is not counted). */
const SEVERITIES = SEVERITY_LEVELS.filter((s): s is keyof SeverityCounts => s !== 'info')

export function useSeverityLabel() {
  const { t } = useTranslation()
  return (s: string) =>
    ({
      critical: t('components.severity.critical', 'Critical'),
      high: t('components.severity.high', 'High'),
      medium: t('components.severity.medium', 'Medium'),
      low: t('components.severity.low', 'Low'),
    })[s] ?? s
}

export function EcosystemBadge({
  ecosystem,
  className,
}: {
  ecosystem: string
  className?: string
}) {
  return (
    <Badge variant="outline" className={cn('font-mono text-[11px] font-normal', className)}>
      {ecosystem}
    </Badge>
  )
}

function SeverityCountChip({
  severity,
  count,
  label,
}: {
  severity: (typeof SEVERITIES)[number]
  count: number
  label: string
}) {
  return (
    <span
      className="inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 text-xs tabular-nums"
      title={label}
    >
      <span aria-hidden className={cn('h-1.5 w-1.5 rounded-full', SEVERITY_DOT_COLORS[severity])} />
      {count}
      <span className="sr-only">{label}</span>
    </span>
  )
}

/**
 * The Vulnerabilities cell of the components table: a count chip per
 * severity, then the KEV pill, as the shared ChipList (whole chips that fit,
 * the rest behind "+N", never cut at the column's edge).
 */
export function VulnChips({
  item,
}: {
  item: { vulnerabilities: SeverityCounts; kev: number; license_violations?: number }
}) {
  const { t } = useTranslation()
  const label = useSeverityLabel()
  const words = componentVulnWords(item, t)
  if (words.length === 0 && !item.license_violations) {
    return (
      <span className="text-xs text-muted-foreground">
        {t('components.vulns.none', 'No open findings')}
      </span>
    )
  }
  const items: ChipListItem[] = []
  let w = 0
  for (const s of SEVERITIES) {
    const n = item.vulnerabilities[s] ?? 0
    if (n)
      items.push({
        key: s,
        text: words[w++],
        node: <SeverityCountChip severity={s} count={n} label={label(s)} />,
      })
  }
  if (item.kev) items.push({ key: 'kev', text: words[w++], node: <KevPill count={item.kev} /> })
  if (item.license_violations)
    items.push({
      key: 'license',
      text: t('components.license.violation', 'Against license rules'),
      node: <LicenseViolationChip count={item.license_violations} />,
    })
  return (
    <div
      role="group"
      className="min-w-0"
      aria-label={SEVERITIES.map((s) => `${item.vulnerabilities[s] ?? 0} ${label(s)}`).join(', ')}
    >
      <ChipList items={items} label={t('components.vulns.label', 'vulnerability counts')} />
    </div>
  )
}

/** Open findings by severity as compact counts; a dash when there are none. */
export function SeverityCountsCell({
  counts,
  className,
}: {
  counts: SeverityCounts
  className?: string
}) {
  const { t } = useTranslation()
  const label = useSeverityLabel()
  const total = SEVERITIES.reduce((n, s) => n + (counts[s] ?? 0), 0)
  if (total === 0) {
    return (
      <span className={cn('text-xs text-muted-foreground', className)}>
        {t('components.vulns.none', 'No open findings')}
      </span>
    )
  }
  return (
    <span
      className={cn('inline-flex flex-wrap items-center gap-1.5', className)}
      aria-label={SEVERITIES.map((s) => `${counts[s] ?? 0} ${label(s)}`).join(', ')}
    >
      {SEVERITIES.map((s) =>
        counts[s] ? (
          <span
            key={s}
            className="inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 text-xs tabular-nums"
            title={label(s)}
          >
            <span aria-hidden className={cn('h-1.5 w-1.5 rounded-full', SEVERITY_DOT_COLORS[s])} />
            {counts[s]}
            <span className="sr-only">{label(s)}</span>
          </span>
        ) : null
      )}
    </span>
  )
}

type Translate = ReturnType<typeof useTranslation>['t']

/**
 * A package's open vulnerabilities as words, most severe first, then the
 * known-exploited count: "1 critical, 2 high, 1 known exploited". Empty when
 * there are none.
 */
export function componentVulnWords(
  item: { vulnerabilities: SeverityCounts; kev: number },
  t: Translate
): string[] {
  const words: string[] = []
  const name: Record<keyof SeverityCounts, string> = {
    critical: t('components.vulns.critical', '{count} critical', {
      count: item.vulnerabilities.critical ?? 0,
    }),
    high: t('components.vulns.high', '{count} high', { count: item.vulnerabilities.high ?? 0 }),
    medium: t('components.vulns.medium', '{count} medium', {
      count: item.vulnerabilities.medium ?? 0,
    }),
    low: t('components.vulns.low', '{count} low', { count: item.vulnerabilities.low ?? 0 }),
  }
  for (const s of SEVERITIES) if (item.vulnerabilities[s]) words.push(name[s])
  if (item.kev) {
    words.push(t('components.vulns.kev', '{count} known exploited', { count: item.kev }))
  }
  return words
}

/** The package breaks the organization's license rules. */
export function LicenseViolationChip({ count }: { count: number }) {
  const { t } = useTranslation()
  if (!count) return null
  return (
    <SignalChip icon={Scale}>
      {t('components.license.violation', 'Against license rules')}
    </SignalChip>
  )
}

export function KevPill({ count }: { count: number }) {
  const { t } = useTranslation()
  if (!count) return null
  return (
    <KevBadge
      title={t('components.kev.hint', 'Known exploited vulnerabilities (CISA KEV)')}
      label={
        count > 1
          ? t('components.kev.count', 'KEV {count}', { count })
          : t('components.kev.one', 'KEV')
      }
    />
  )
}

export function FixPill({ available, compact = false }: { available: boolean; compact?: boolean }) {
  const { t } = useTranslation()
  const label = t('components.fix.available', 'Fix available')
  if (!available) return <span className="text-xs text-muted-foreground">—</span>
  if (!compact) return <SignalChip icon={CheckCircle2}>{label}</SignalChip>
  return (
    <span className="inline-flex items-center gap-1 text-xs text-success" title={label}>
      <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden />
      <span className="sr-only">{label}</span>
    </span>
  )
}

export function LicenseList({
  licenses,
  max = 1,
  oneLine = false,
}: {
  licenses: string[]
  max?: number
  /** In a table row: never wraps; plain text, a long license id ends in an ellipsis. */
  oneLine?: boolean
}) {
  const { t } = useTranslation()
  if (!licenses.length) {
    return (
      <span className="text-xs text-muted-foreground">
        {t('components.license.unknown', 'Unknown')}
      </span>
    )
  }
  if (oneLine) {
    // A table row: whole license chips that fit, then "+N" opening the rest.
    return (
      <ChipList
        label={t('components.license.label', 'licenses')}
        items={licenses.map((l) => ({
          key: l,
          text: l,
          node: (
            <Badge variant="secondary" className="max-w-[12rem] truncate font-normal" title={l}>
              {l}
            </Badge>
          ),
        }))}
      />
    )
  }
  const shown = licenses.slice(0, max)
  const more = licenses.length - shown.length
  return (
    <span className="inline-flex min-w-0 flex-wrap items-center gap-1" title={licenses.join(', ')}>
      {shown.map((l) => (
        <Badge key={l} variant="secondary" className="max-w-[12rem] truncate font-normal">
          {l}
        </Badge>
      ))}
      {more > 0 && <span className="shrink-0 text-xs text-muted-foreground">+{more}</span>}
    </span>
  )
}

export function useRelationshipLabel() {
  const { t } = useTranslation()
  return (r: Relationship | string) =>
    ({
      direct: t('components.relationship.direct', 'Direct'),
      transitive: t('components.relationship.transitive', 'Transitive'),
      unknown: t('components.relationship.unknown', 'Unknown'),
    })[r] ?? r
}

export function useScopeLabel() {
  const { t } = useTranslation()
  // Not every report says when a package is used; a missing scope is not "runtime".
  return (s: DependencyScope | string | undefined) =>
    ({
      unknown: t('components.scope.unknown', 'Unknown'),
      runtime: t('components.scope.runtime', 'Runtime'),
      development: t('components.scope.development', 'Development'),
      test: t('components.scope.test', 'Test'),
      optional: t('components.scope.optional', 'Optional'),
      build: t('components.scope.build', 'Build'),
      provided: t('components.scope.provided', 'Provided'),
    })[s || 'unknown'] ?? s
}

export function RelationshipPill({ relationship }: { relationship: Relationship }) {
  const label = useRelationshipLabel()
  return (
    <Badge
      variant="outline"
      className={cn(
        'font-normal',
        relationship === 'direct' && 'border-primary/40 text-primary',
        relationship === 'unknown' && 'text-muted-foreground'
      )}
    >
      {label(relationship)}
    </Badge>
  )
}
