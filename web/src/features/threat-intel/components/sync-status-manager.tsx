'use client'

import { useState } from 'react'
import Link from '@/components/link'
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { EmptyState } from '@/features/shared/components/empty-state'
import { RunStatusBadge } from '@/features/shared/components/run-status-badge'
import { cn } from '@/lib/utils'
import { useTranslation } from '@/context/i18n-provider'
import { dateFnsLocaleFor } from '@/lib/format-date'
import {
  Check,
  X,
  Clock,
  AlertTriangle,
  TrendingUp,
  AlertOctagon,
  Rss,
  Github,
  Database,
  ShieldAlert,
} from 'lucide-react'
import { formatDistanceToNow } from 'date-fns'
import type { SyncStatus } from '@/lib/api/threatintel-types'
import { formatNumber } from '@/lib/app-locale'

interface SyncStatusManagerProps {
  statuses: SyncStatus[]
  /** Kept for callers; the tab is read only, the page header refreshes. */
  onRefresh?: () => void
  className?: string
}

interface SourceConfig {
  /** Proper noun of the feed, not translated. Ignored when nameKey is set. */
  name: string
  /** i18n key of the feed's name, for a feed whose name is a description. */
  nameKey?: string
  /** i18n key of the one-line description. */
  descriptionKey: string
  icon: typeof TrendingUp
}

const sourceConfig: Record<string, SourceConfig> = {
  epss: {
    name: 'EPSS',
    descriptionKey: 'threatIntel.sync.epssDescription',
    icon: TrendingUp,
  },
  kev: {
    name: 'CISA KEV',
    descriptionKey: 'threatIntel.sync.kevDescription',
    icon: AlertOctagon,
  },
  vulnfeed: {
    name: 'vulnfeed',
    nameKey: 'threatIntel.sync.vulnfeedName',
    descriptionKey: 'threatIntel.sync.vulnfeedDescription',
    icon: Rss,
  },
  nvd: {
    name: 'NVD',
    descriptionKey: 'threatIntel.sync.nvdDescription',
    icon: Database,
  },
  osv: {
    name: 'OSV',
    descriptionKey: 'threatIntel.sync.osvDescription',
    icon: Database,
  },
  ghsa: {
    name: 'GitHub advisories',
    nameKey: 'threatIntel.sync.ghsaName',
    descriptionKey: 'threatIntel.sync.ghsaDescription',
    icon: Github,
  },
  advisory_cards: {
    name: 'Advisory cards',
    nameKey: 'threatIntel.sync.advisoryCardsName',
    descriptionKey: 'threatIntel.sync.advisoryCardsDescription',
    icon: ShieldAlert,
  },
  program_feed: {
    name: 'Program feed',
    nameKey: 'threatIntel.sync.programFeedName',
    descriptionKey: 'threatIntel.sync.programFeedDescription',
    icon: Rss,
  },
}

/**
 * The display config of a feed. The API sends one row per feed it syncs, and a
 * feed this console has no entry for yet (a new one, or a newer server) shows
 * under its own id with a generic description instead of crashing the tab.
 */
function configFor(source: string): SourceConfig {
  return (
    sourceConfig[source] ?? {
      name: source,
      descriptionKey: 'threatIntel.sync.otherDescription',
      icon: Rss,
    }
  )
}

/**
 * Sync Status Manager - Control panel for threat intel data sync
 */
export function SyncStatusManager({ statuses, className }: SyncStatusManagerProps) {
  const { t } = useTranslation()
  // One card, one row per source (divided) — not a bordered box per source
  // nested inside the card. No refresh button here: the page header has one.
  return (
    <Card className={className}>
      <CardHeader>
        <CardTitle>{t('threatIntel.sync.title')}</CardTitle>
        <CardDescription>{t('threatIntel.sync.description')}</CardDescription>
      </CardHeader>
      <CardContent>
        {statuses.length === 0 ? (
          <EmptyState
            card={false}
            icon={Clock}
            title={t('threatIntel.sync.emptyTitle')}
            description={t('threatIntel.sync.emptyDescription')}
          />
        ) : (
          <div className="divide-y">
            {statuses.map((status) => (
              <SyncStatusRow key={status.source} status={status} />
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  )
}

interface SyncStatusRowProps {
  status: SyncStatus
}

function SyncStatusRow({ status }: SyncStatusRowProps) {
  const { t, locale } = useTranslation()
  const dateLocale = dateFnsLocaleFor(locale)
  // Read once per row: a render must not depend on the clock.
  const [now] = useState(() => Date.now())

  const config = configFor(status.source)
  const feedName = config.nameKey ? t(config.nameKey) : config.name
  const Icon = config.icon

  return (
    <div className="flex flex-col gap-3 py-4 first:pt-0 last:pb-0 sm:flex-row sm:items-start">
      <Icon className="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground" />

      {/* Info */}
      <div className="min-w-0 flex-1 space-y-1">
        <div className="flex items-center gap-2">
          <h3 className="text-sm font-semibold">{feedName}</h3>
          <SyncStatusBadge status={status.last_sync_status} />
        </div>
        <p className="text-sm text-muted-foreground">{t(config.descriptionKey)}</p>

        {/* Sync details */}
        <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
          {status.last_sync_at && (
            <div className="flex items-center gap-1">
              <Clock className="h-3 w-3" />
              <span>
                {t('threatIntel.sync.lastSync', undefined, {
                  time: formatDistanceToNow(new Date(status.last_sync_at), {
                    addSuffix: true,
                    locale: dateLocale,
                  }),
                })}
              </span>
            </div>
          )}
          {status.last_sync_status === 'failed' && (
            <span>
              {status.last_success_at
                ? t('threatIntel.sync.lastSuccess', undefined, {
                    time: formatDistanceToNow(new Date(status.last_success_at), {
                      addSuffix: true,
                      locale: dateLocale,
                    }),
                  })
                : t('threatIntel.sync.neverSucceeded')}
            </span>
          )}
          {status.records_synced > 0 && (
            <span>
              {t('threatIntel.sync.records', undefined, {
                n: formatNumber(status.records_synced),
              })}
            </span>
          )}
          {status.next_sync_at &&
            (new Date(status.next_sync_at).getTime() < now ? (
              // A next run in the past is overdue, not "next: 3 days ago".
              <span>{t('threatIntel.sync.nextOverdue', 'Next import: overdue')}</span>
            ) : (
              <span>
                {t('threatIntel.sync.next', undefined, {
                  time: formatDistanceToNow(new Date(status.next_sync_at), {
                    addSuffix: true,
                    locale: dateLocale,
                  }),
                })}
              </span>
            ))}
        </div>

        {/* Error message */}
        {status.last_error && (
          <Alert variant="destructive" className="mt-2 py-2 text-xs">
            <AlertTriangle />
            <AlertDescription className="text-xs">{status.last_error}</AlertDescription>
          </Alert>
        )}
      </div>

      {/* Read only: the platform runs the feeds; an organization neither starts nor stops them. */}
      {!status.enabled && (
        <Badge variant="outline" className="shrink-0 self-start">
          {t('threatIntel.sync.off', 'Off')}
        </Badge>
      )}
    </div>
  )
}

function SyncStatusBadge({ status }: { status: SyncStatus['last_sync_status'] }) {
  const { t } = useTranslation()
  // The canonical run-status badge covers every state but "never".
  if (status === 'never') return <Badge variant="secondary">{t('threatIntel.sync.never')}</Badge>
  return <RunStatusBadge status={status === 'success' ? 'completed' : status} />
}

interface CompactSyncStatusProps {
  statuses: SyncStatus[]
  className?: string
}

/**
 * Compact Sync Status - Minimal display for dashboard headers
 */
export function CompactSyncStatus({ statuses, className }: CompactSyncStatusProps) {
  const { t, locale } = useTranslation()
  // Handle empty statuses
  if (!statuses || statuses.length === 0) {
    return (
      <div className={cn('flex items-center gap-2 text-sm', className)}>
        <Clock className="h-4 w-4 text-muted-foreground" />
        <span className="text-muted-foreground">{t('threatIntel.sync.noData')}</span>
      </div>
    )
  }

  const failed = statuses.filter((s) => s.last_sync_status === 'failed')
  const anyFailed = failed.length > 0
  const anyPending = statuses.some((s) => s.last_sync_status === 'pending')
  // The header names the failing feeds and links to their rows (UX-125); its
  // time is that of the failure, not of whichever feed is listed first.
  const failedNames = failed.map((s) => {
    const c = configFor(s.source)
    return c.nameKey ? t(c.nameKey) : c.name
  })
  const shownAt = anyFailed ? failed[0].last_sync_at : statuses[0].last_sync_at

  // Only a failure is coloured; healthy and pending read as quiet status text.
  let statusIcon = Check
  let statusColor = 'text-muted-foreground'
  let statusLabel = t('threatIntel.sync.allHealthy')

  if (anyFailed) {
    statusIcon = X
    statusColor = 'text-destructive'
    statusLabel = t('threatIntel.sync.failedNamed', undefined, {
      count: failed.length,
      feeds: failedNames.join(', '),
    })
  } else if (anyPending) {
    statusIcon = Clock
    statusLabel = t('threatIntel.sync.pending')
  }

  const StatusIcon = statusIcon

  return (
    <div className={cn('flex items-center gap-2 text-sm', className)}>
      <StatusIcon className={cn('h-4 w-4', statusColor)} />
      {anyFailed ? (
        <Link
          href="/threat-intel?tab=sync"
          className="text-muted-foreground underline-offset-4 hover:underline"
          data-testid="sync-failed-link"
        >
          {statusLabel}
        </Link>
      ) : (
        <span className="text-muted-foreground">{statusLabel}</span>
      )}
      {shownAt && (
        <span className="text-xs text-muted-foreground">
          (
          {formatDistanceToNow(new Date(shownAt), {
            addSuffix: true,
            locale: dateFnsLocaleFor(locale),
          })}
          )
        </span>
      )}
    </div>
  )
}
