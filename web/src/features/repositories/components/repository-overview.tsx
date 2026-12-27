'use client'

import type { RiskScan } from '@/features/shared/lib/risk-scan'
import type { ReactNode } from 'react'
import { AlertTriangle, CheckCircle, GitBranch, History, Play } from 'lucide-react'
import Link from '@/components/link'
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { SeverityBadge } from '@/components/ui/severity-badge'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { EntityActivity } from '@/features/activity/components/entity-activity'
import type { ActivityItem } from '@/features/activity/types'
import { AssetTimeline } from '@/features/assets/components/asset-timeline'
import { useAssetChanges } from '@/features/assets/hooks/use-asset-timeline'
import { ATTRIBUTE_LABEL, type TrackedAttribute } from '@/features/assets/lib/attribute-sources'
import { useAttributeValue } from '@/features/assets/lib/use-attribute-value'
import { useComponentsSummary } from '@/features/components/api/hooks'
import type { ApiFinding } from '@/features/findings/api/finding-api.types'
import { useFindingsApi, useFindingStatsApi } from '@/features/findings/api/use-findings-api'
import { FindingStatusBadge } from '@/features/findings/components/finding-status-badge'
import type { FindingStatus } from '@/features/findings/types/finding.types'
import { EmptyState, ErrorState, RelativeTime, RiskScoreBadge } from '@/features/shared'
import { BreakText } from '@/features/shared/components/break-text'
import { EmptyCell } from '@/features/shared/components/empty-cell'
import { MetricStrip, type MetricStripItem } from '@/features/shared/components/metric-strip'
import { SeverityStrip, type SeverityCounts } from '@/features/shared/components/severity-strip'
import { SlaStatusBadge } from '@/features/sla/components/sla-status-badge'
import { initials } from '@/lib/initials'
import { Permission, usePermissions } from '@/lib/permissions'
import { cn } from '@/lib/utils'
import { useBranchFigures, useRepositoryBranchPage } from '../hooks/use-repositories'
import { FINDING_ROW, FINDING_ROW_BADGES, FINDING_ROW_TEXT } from '../lib/finding-row'
import { commitReported } from '../lib/time-ago'
import type { Branch } from '../types/repository.types'
import { BranchStatusBadge } from './branch-status-badge'

/** Shown of the open critical and high findings. */
const SHOWN = 5

export interface RepositoryOverviewProps {
  id: string
  name: string
  riskScore: number
  /** What stands behind a score of 0. */
  riskScan: RiskScan
  /** Absent when nobody named one. */
  defaultBranch?: string
  lastScannedAt?: string
  branchesEnabled: boolean
  onOpenBranches: () => void
}

/**
 * The overview of a repository (docs/specs/repository-page-figures.md). Every
 * figure is the server's count over the whole repository, never the rows that
 * happen to be loaded; a figure nobody reported reads "Not known".
 */
export function RepositoryOverview({
  id,
  name,
  riskScore,
  riskScan,
  defaultBranch,
  lastScannedAt,
  branchesEnabled,
  onOpenBranches,
}: RepositoryOverviewProps) {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const readsFindings = can(Permission.FindingsRead)
  const readsComponents = can(Permission.ComponentsRead)

  // The repository's own page counts it also when it is out of scope.
  const stats = useFindingStatsApi(
    { asset_id: id, state: 'open', out_of_scope: 'include', sla_breakdown: true },
    { enabled: readsFindings }
  )
  const worst = useFindingsApi(
    {
      asset_id: id,
      state: 'open',
      severities: ['critical', 'high'],
      out_of_scope: 'include',
      per_page: SHOWN,
    },
    { enabled: readsFindings }
  )
  const components = useComponentsSummary({ asset_id: id })
  const { list: all, passed } = useBranchFigures(id, branchesEnabled)
  // The same read as DefaultBranchNotice above the tabs: one request for both.
  const named = useRepositoryBranchPage(
    id,
    { exact_name: defaultBranch ?? '', per_page: '1' },
    branchesEnabled && !!defaultBranch
  )
  const main = named.data?.branches.find((b) => b.name === defaultBranch)
  const readingMain = branchesEnabled && !!defaultBranch && !named.data && !named.error
  /** Why there is no figure of the default branch; undefined while that is not known. */
  const gap = !defaultBranch
    ? t('assets.repository.defaultBranch.notKnown', 'Default branch not known')
    : named.data
      ? t('assets.repository.defaultBranch.notScannedYet', '{name} has not been scanned yet.', {
          name: defaultBranch,
        })
      : named.error
        ? t('assets.repository.overview.branchNotRead', '{name} could not be read.', {
            name: defaultBranch,
          })
        : undefined

  const notKnown = t('assets.repository.overview.notKnown', 'Not known')
  /** A figure, its placeholder while it loads, or the empty cell when it could not be read. */
  const figure = <T,>(
    read: { data?: T; error?: unknown },
    value: (data: T) => MetricStripItem['value']
  ): MetricStripItem['value'] => {
    if (read.data) return value(read.data)
    if (read.error) {
      return <EmptyCell title={t('assets.repository.overview.notRead', 'Could not be read')} />
    }
    return <Skeleton className="h-6 w-12" />
  }
  const findingsHref = (extra: Record<string, string>) =>
    `/findings?${new URLSearchParams({ asset_id: id, state: 'open', ...extra, out_of_scope: 'include' })}`

  const severities: SeverityCounts = stats.data?.open_by_severity ?? {}
  const open = stats.data?.open_count ?? 0
  const items: MetricStripItem[] = []
  if (readsFindings) {
    items.push(
      {
        key: 'critical-high',
        label: t('assets.repository.overview.criticalHighShort', 'Critical and high'),
        value: figure(stats, () => (severities.critical ?? 0) + (severities.high ?? 0)),
        tone: 'danger',
        hint:
          stats.data &&
          t(
            'assets.repository.overview.openFindings',
            '{count, plural, one {# open finding} other {# open findings}}',
            { count: open }
          ),
        href: findingsHref({ severity: 'critical,high' }),
      },
      {
        key: 'sla-overdue',
        label: t('assets.repository.overview.slaOverdue', 'SLA overdue'),
        value: figure(stats, (s) => s.sla?.past_due ?? notKnown),
        tone: 'danger',
        hint: stats.data?.sla
          ? t('assets.repository.overview.dueSoon', '{count} due soon', {
              count: stats.data.sla.due_soon,
            })
          : undefined,
        href: findingsHref({ sla_status: 'overdue,exceeded' }),
      }
    )
  }
  if (branchesEnabled) {
    items.push({
      key: 'branches',
      label: t('assets.repository.overview.branches', 'Branches'),
      value: figure(all, (b) => b.total || notKnown),
      hint:
        all.data?.total && passed !== undefined
          ? t('assets.repository.overview.passed', '{count} passed', { count: passed })
          : undefined,
      onClick: onOpenBranches,
    })
  }
  if (readsComponents) {
    const packages = components.data?.packages
    items.push({
      key: 'components',
      label: t('assets.repository.overview.components', 'Components'),
      value: figure(components, (c) => c.packages || notKnown),
      hint: packages
        ? t('assets.repository.overview.vulnerable', '{count} vulnerable', {
            count: components.data?.vulnerable_packages ?? 0,
          })
        : components.data
          ? t('assets.repository.overview.noPackageList', 'No package list received')
          : undefined,
      href: packages ? `/components?${new URLSearchParams({ asset_id: id })}` : undefined,
      notMeasured: !packages,
    })
  }
  items.push({
    key: 'risk',
    label: t('assets.overview2.riskScore', 'Risk score'),
    value: <RiskScoreBadge score={riskScore} scan={riskScan} size="lg" />,
  })

  return (
    <div className="space-y-6">
      {!lastScannedAt && all.data?.total === 0 && open > 0 && <NotScannedYet />}
      {/* metric-error-ok: each figure is a read of its own and shows its own failure */}
      <MetricStrip items={items} />

      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <GitBranch className="h-4 w-4" />
              {main
                ? t('assets.repository.overview.defaultBranch', 'Default branch')
                : t('assets.repository.overview.securityPosture', 'Security posture')}
            </CardTitle>
          </CardHeader>
          <CardContent>
            {main ? (
              <DefaultBranchFigures branch={main} />
            ) : (
              <div className="space-y-4">
                {stats.data && (
                  <SeverityFigures
                    counts={severities}
                    sum={t('assets.repository.overview.open', '{count} open', { count: open })}
                  />
                )}
                {gap && (
                  <p className="text-muted-foreground flex items-center gap-1.5 text-xs">
                    <GitBranch className="h-3.5 w-3.5 shrink-0" />
                    <span className="min-w-0">
                      <BreakText>{gap}</BreakText>
                    </span>
                  </p>
                )}
              </div>
            )}
          </CardContent>
        </Card>
        <ChangesCard id={id} name={name} />
      </div>

      {readsFindings && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 text-destructive" />
              {t('assets.repository.overview.criticalHigh', 'Critical and high severity findings')}
            </CardTitle>
            <CardDescription>
              {t('assets.repository.overview.criticalHighHint', 'Open findings to handle first')}
            </CardDescription>
          </CardHeader>
          <CardContent>
            {worst.data ? (
              worst.data.data.length > 0 ? (
                <div className="space-y-3">
                  {worst.data.data.map((f) => (
                    <FindingRow key={f.id} finding={f} />
                  ))}
                </div>
              ) : readingMain ? (
                <Skeleton className="h-16 w-full" />
              ) : main && main.scanStatus !== 'not_scanned' ? (
                <EmptyState
                  icon={CheckCircle}
                  title={t(
                    'assets.repository.overview.noCriticalHigh',
                    'No critical or high severity findings'
                  )}
                />
              ) : (
                // Nothing recorded is not the same as nothing there.
                <EmptyState
                  icon={AlertTriangle}
                  title={t(
                    'assets.repository.overview.noneRecorded',
                    'No open critical or high severity findings are recorded'
                  )}
                  description={gap}
                />
              )
            ) : worst.error ? (
              <ErrorState
                title={t('assets.repository.findings.title', 'Findings')}
                error={worst.error}
                onRetry={() => void worst.mutate()}
              />
            ) : (
              <Skeleton className="h-16 w-full" />
            )}
          </CardContent>
        </Card>
      )}
    </div>
  )
}

function NotScannedYet() {
  const { t } = useTranslation()
  return (
    // On a phone the text goes under the icon instead of being squeezed.
    <div className="flex flex-wrap items-center gap-3 rounded-lg border bg-card p-4">
      <div className="bg-primary/10 text-primary flex h-9 w-9 shrink-0 items-center justify-center rounded-lg">
        <Play className="h-4 w-4" />
      </div>
      <div className="min-w-0 flex-1 basis-56">
        <p className="text-sm font-medium">
          {t(
            'assets.repository.notScannedYet',
            'This repository has findings imported from other tools, but {product} has not scanned it yet.'
          )}
        </p>
        <p className="text-muted-foreground text-xs">
          {t(
            'assets.repository.runFirstScanHint',
            'Run a scan to list its branches and components and to follow findings and deadlines per branch.'
          )}
        </p>
      </div>
    </div>
  )
}

function SeverityFigures({ counts, sum }: { counts?: SeverityCounts; sum: ReactNode }) {
  const { t } = useTranslation()
  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between text-sm">
        <span>{t('assets.repository.overview.findingsBySeverity', 'Findings by severity')}</span>
        <span className="text-muted-foreground">{sum}</span>
      </div>
      {counts && <SeverityStrip counts={counts} />}
    </div>
  )
}

function DefaultBranchFigures({ branch }: { branch: Branch }) {
  const { t } = useTranslation()
  const scanned = branch.scanStatus !== 'not_scanned'
  const { total, bySeverity } = branch.findingsSummary
  const { critical, high, medium, low } = bySeverity
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2">
          <code className="min-w-0 rounded bg-muted px-2 py-1 text-sm [overflow-wrap:anywhere]">
            <BreakText>{branch.name}</BreakText>
          </code>
          <BranchStatusBadge status={branch.scanStatus} />
        </div>
        {scanned && <RelativeTime date={branch.lastScannedAt} past className="text-sm" />}
      </div>
      {scanned ? (
        <SeverityFigures
          // A branch sends four severities and its total: the rest is info.
          counts={{
            critical,
            high,
            medium,
            low,
            info: Math.max(0, total - critical - high - medium - low),
          }}
          sum={t('assets.repository.overview.open', '{count} open', { count: total })}
        />
      ) : (
        <SeverityFigures sum={t('assets.repository.overview.notKnown', 'Not known')} />
      )}
      {branch.lastCommitSha && (
        <div className="flex items-center gap-3 rounded-lg bg-muted/50 p-3">
          {branch.lastCommitAuthor && (
            <Avatar className="h-8 w-8">
              <AvatarFallback>{initials(branch.lastCommitAuthor)}</AvatarFallback>
            </Avatar>
          )}
          <div className="min-w-0 flex-1">
            <p className="truncate text-sm">
              {branch.lastCommitMessage ||
                t('assets.repository.branches.col.lastCommit', 'Last commit')}
            </p>
            <p className="text-xs text-muted-foreground">
              {[branch.lastCommitAuthor, commitReported(branch.lastCommitAt, t)]
                .filter(Boolean)
                .join(', ')}
            </p>
          </div>
          <code className="rounded bg-muted px-1.5 py-0.5 text-xs">
            {branch.lastCommitSha.slice(0, 7)}
          </code>
        </div>
      )}
    </div>
  )
}

/** The recorded changes of the repository: who or what changed which value, and when. */
function ChangesCard({ id, name }: { id: string; name: string }) {
  const { t } = useTranslation()
  const value = useAttributeValue()
  const { events, error, isLoading, mutate } = useAssetChanges(id, {})
  const items: ActivityItem[] = events.slice(0, 1).map((e) => ({
    kind: 'event',
    id: e.id,
    at: e.at,
    actor: { name: '', kind: e.actor_id ? 'user' : 'system' },
    icon: History,
    summary: `${t(
      `assetSources.attribute.${e.attribute}`,
      ATTRIBUTE_LABEL[e.attribute as TrackedAttribute] ?? e.attribute
    )}: ${value(e.attribute, e.new_value)}`,
  }))
  if (error) {
    return (
      <ErrorState
        title={t('assetTimeline.errorTitle', 'the change timeline')}
        error={error}
        onRetry={() => void mutate()}
      />
    )
  }
  if (!isLoading && items.length === 0) {
    return <EmptyState icon={History} title={t('assetTimeline.emptyTitle', 'No changes yet')} />
  }
  return (
    <EntityActivity
      entityKey={`repository:${id}`}
      subject={name}
      items={items}
      loading={isLoading}
      triggerClassName="self-start"
      triggerHeadline={t('assets.repository.overview.latestChange', 'Latest change')}
      customBody={<AssetTimeline assetId={id} />}
    />
  )
}

function FindingRow({ finding: f }: { finding: ApiFinding }) {
  const assignee = f.assigned_to_user?.name
  return (
    <Link
      href={`/findings/${f.id}`}
      className={cn(FINDING_ROW, 'rounded-lg border p-3 hover:bg-muted/50')}
    >
      <SeverityBadge severity={f.severity} variant="soft" />
      <span className={FINDING_ROW_TEXT}>
        <span className="block truncate text-sm font-medium">{f.title || f.message}</span>
        {f.file_path && (
          <span className="mt-0.5 block truncate text-xs text-muted-foreground">
            {f.file_path}
            {f.start_line ? `:${f.start_line}` : ''}
          </span>
        )}
      </span>
      <span className={cn(FINDING_ROW_BADGES, 'sm:items-center')}>
        <FindingStatusBadge status={f.status as FindingStatus} />
        {f.sla_status && f.sla_status !== 'not_applicable' && (
          <SlaStatusBadge status={f.sla_status} />
        )}
        {assignee && (
          <Avatar className="h-6 w-6">
            <AvatarImage alt={assignee} />
            <AvatarFallback>{initials(assignee)}</AvatarFallback>
          </Avatar>
        )}
      </span>
    </Link>
  )
}
