'use client'

import Link from '@/components/link'
import { Progress } from '@/components/ui/progress'
import { RunStatusBadge } from '@/features/shared'
import { useTranslation } from '@/context/i18n-provider'
import type { ScanConfig } from '@/lib/api/scan-types'
import { formatRelativePast } from '@/lib/format-date'
import { formatAbsoluteTime, formatPercent } from '@/lib/format-metric'
import { safeHref } from '@/lib/safe-href'
import { formatScanDate } from '../lib/format'
import { isRunInProgress, runHref } from '../lib/run-display'
import { isWaitingForSensor, lastRunOf, lastRunReason } from '../lib/scan-status'

/**
 * A scan's latest run in the side panel, first thing in the overview: its
 * state, how far it is, when, and a link to the run. The one place the panel
 * says it. As high in every state, so nothing moves when a run starts or ends:
 * on a phone the line of the bar stays when there is no bar.
 */
export function LatestRunRow({ config }: { config: ScanConfig }) {
  const { t, locale } = useTranslation()
  const run = lastRunOf(config)
  const waiting = isWaitingForSensor(run)
  const live = !!run && isRunInProgress(run)
  // Unknown progress is no bar and no number, never 0%.
  const progress =
    live && !waiting && typeof run.progress === 'number' && Number.isFinite(run.progress)
      ? Math.max(0, Math.min(100, Math.round(run.progress)))
      : null
  const at = run ? (run.started_at ?? run.created_at) : config.last_run_at
  const since = live ? formatRelativePast(at, locale) : null
  return (
    <section data-slot="latest-run" aria-label={t('scans.sheet.lastRun')} className="space-y-1">
      <div className="flex min-h-5 items-center justify-between gap-3">
        <h3 className="text-sm font-medium">{t('scans.sheet.lastRun')}</h3>
        {run && (
          <Link
            href={safeHref(runHref(run.id)) ?? '#'}
            className="shrink-0 text-xs font-medium underline underline-offset-2"
          >
            {t('scans.sheet.openRun')}
          </Link>
        )}
      </div>
      <div className="flex min-h-9 flex-wrap content-start items-center gap-x-3 gap-y-1.5 text-xs text-muted-foreground tabular-nums sm:min-h-5 sm:flex-nowrap">
        {run ? (
          <RunStatusBadge
            status={waiting ? 'queued' : run.status}
            label={waiting ? t('scans.cell.waitingForSensor') : undefined}
            title={lastRunReason(run, t, locale)}
          />
        ) : (
          !at && <span className="text-sm">{t('scans.sheet.notRunYet')}</span>
        )}
        {progress !== null && (
          <>
            <Progress
              value={progress}
              aria-label={t('scans.sheet.runProgress')}
              className="order-last h-1.5 basis-full sm:order-none sm:min-w-12 sm:flex-1 sm:basis-0"
            />
            <span aria-hidden>{formatPercent(progress)}</span>
          </>
        )}
        {at && (
          <time dateTime={at} title={formatAbsoluteTime(at, locale)}>
            {since ? t('scans.runDetail.started', undefined, { time: since }) : formatScanDate(at)}
          </time>
        )}
      </div>
    </section>
  )
}
