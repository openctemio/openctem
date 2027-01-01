'use client'

import { RunReceiptSection } from '@/features/findings/components/receipt-summary'
import { seenByFindingsHref } from '@/features/findings/api/receipts-api'
import { IntensityBadge } from './intensity-badge'
import dynamic from 'next/dynamic'
import { useTranslation } from '@/context/i18n-provider'
import { enTranslate, type Translate } from '../lib/translate'
import Link from '@/components/link'
import { CircleAlert, Hash, XCircle } from 'lucide-react'
import { useState } from 'react'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Permission, useHasPermission } from '@/lib/permissions'
import { getErrorMessage } from '@/lib/api/error-handler'
import { isRunInProgress, runTargetNote } from '../lib/run-display'
import { toast } from 'sonner'

import { Skeleton } from '@/components/ui/skeleton'
import { RunDispatchPanel } from '@/features/scan-zones'
import {
  DetailCallout,
  DetailCopyId,
  DetailField,
  DetailFieldGrid,
  DetailHeader,
  DetailSection,
  DetailSections,
  DetailSheet,
  DetailTabs,
  ErrorState,
  MetaItem,
  RunStatusBadge,
  useDetailTab,
} from '@/features/shared'
import { get, post } from '@/lib/api/client'
import { useFollow } from '@/lib/api/use-follow'
import { scanRunEndpoints } from '@/lib/api/endpoints'
import type { ScanRun } from '@/lib/api/scan-types'
import { copyToClipboard } from '@/lib/clipboard'
import { toDisplayText } from '@/lib/untrusted-text'
import { runExtraMessage, runMessage, runRefusalReason } from '@/features/scans/lib/scan-status'
import { formatScanDuration } from '@/features/scans/lib/format'
import {
  elapsedMs,
  runDeadline,
  runKindLabel,
  runRefreshInterval,
  runSubjectFindingId,
  runTaskProgress,
} from '@/features/scans/lib/run-display'
import { RunLogTab } from './run-log-tab'
import { RunSentWith, stepsWithSentWith } from './run-sent-with'
import { RunTasksTable } from './run-tasks-table'
import { RunZoneSplitPanel } from './run-zone-split'
import { WindowWaits } from '@/features/scan-windows'
import { RunStageLanes } from './run-stage-lanes'
import { RunScopeDecisions } from './run-scope-decisions'
import { NamesHidden } from './names-hidden'
import { RunSelectionFacts } from './selection-notes'
import { RunTimeline } from './run-timeline'
import { formatDateTime, formatNumber } from '@/lib/app-locale'
import { loadPart } from '@/lib/deployment-skew'

// Lazy: the run flow loads only when a workflow run is opened.
const RunMap = dynamic(() => loadPart(() => import('./run-map').then((m) => m.RunMap)), {
  ssr: false,
})

const RUN_TABS = ['overview', 'log'] as const

interface RunDetailSheetProps {
  runId: string | null
  onOpenChange: (open: boolean) => void
}

function formatTime(ts?: string) {
  return ts ? formatDateTime(new Date(ts)) : '—'
}

function durationOf(run: ScanRun, t: Translate): string | null {
  const ms = elapsedMs(run)
  if (ms === undefined) return null
  const label = ms < 1000 ? '<1s' : formatScanDuration(ms)
  return run.completed_at ? label : t('scans.runDetail.soFar', undefined, { duration: label })
}

/** The text with its first letter in lower case, to follow "Blocked: ". */
function lowerFirst(text: string): string {
  return text.charAt(0).toLowerCase() + text.slice(1)
}

/** The callout over a run's message: what its status means, in its tone. */
export function runOutcomeCallout(
  status: string,
  t: Translate = enTranslate
): {
  tone: 'warning' | 'destructive' | 'info'
  title: string
} {
  switch (status) {
    case 'partial':
      return {
        tone: 'warning',
        title: t('scans.runDetail.partial'),
      }
    case 'timeout':
      return { tone: 'destructive', title: t('scans.runDetail.timeout') }
    case 'canceled':
      return { tone: 'info', title: t('scans.runDetail.canceled') }
    case 'failed':
      return { tone: 'destructive', title: t('scans.runDetail.failed') }
    case 'blocked':
      return { tone: 'destructive', title: t('scans.runDetail.blocked') }
    default:
      return { tone: 'info', title: t('scans.runDetail.message') }
  }
}

/**
 * One scan run: status, timing and what its trigger dispatched (resolved and
 * excluded targets, zone routing, targets not scanned and why).
 */
export function RunDetailSheet({ runId, onOpenChange }: RunDetailSheetProps) {
  const { t, locale } = useTranslation()
  const {
    data: run,
    error,
    isLoading,
    mutate,
  } = useFollow<ScanRun>(
    runId ? scanRunEndpoints.get(runId) : null,
    (url: string) => get<ScanRun>(url),
    // Live while the run is: status, task counts and duration refresh every
    // 5 s until it settles, then polling stops (a finished run never moves).
    runRefreshInterval,
    { revalidateOnFocus: false }
  )
  const [tab, setTab] = useDetailTab('run_tab', RUN_TABS)
  const duration = run ? durationOf(run, t) : null
  const progress = run ? runTaskProgress(run.task_summary, t) : null
  // A blocked run's reason is said once, in the callout's title; its message
  // follows only when it says more than the reason.
  const blockedReason = run?.status === 'blocked' ? runRefusalReason(run, t) : undefined
  const blockedMessage = blockedReason
    ? runExtraMessage(run, t, locale)
    : runMessage(run, t, locale)
  const deadline = run ? runDeadline(run, t) : null
  // A run that executes no scan workflow (a retest) has no stages or
  // dispatch plan; it is about a finding instead.
  const isScanRun = !run?.kind || run.kind === 'scan' || run.kind === 'quick'
  const findingId = run ? runSubjectFindingId(run) : null
  // Cancel, for a run in progress (the API gates it with scans:write).
  // Both hooks always run; either permission opens the record, as on the API.
  const readsScope = useHasPermission(Permission.ScopeRead)
  const readsPrograms = useHasPermission(Permission.ProgramsRead)
  const canReadWhy = isScanRun && (readsScope || readsPrograms)
  const canCancel = useHasPermission(Permission.ScansWrite) && !!run && isRunInProgress(run)
  const [confirmCancel, setConfirmCancel] = useState(false)
  const [canceling, setCanceling] = useState(false)
  const cancelRun = async () => {
    if (!runId) return
    setCanceling(true)
    try {
      await post(scanRunEndpoints.cancel(runId), {})
      toast.success(t('scans.runDetail.canceledToast'))
      setConfirmCancel(false)
      await mutate()
    } catch (err) {
      toast.error(getErrorMessage(err, t('scans.runDetail.cancelFailed')))
    } finally {
      setCanceling(false)
    }
  }

  return (
    <>
      <ConfirmDialog
        open={confirmCancel}
        onOpenChange={(open) => !open && !canceling && setConfirmCancel(false)}
        destructive
        title={t('scans.runDetail.cancelTitle')}
        desc={t('confirm.scan.cancelRunDesc')}
        cancelBtnText={t('confirm.keepRunning')}
        confirmText={t('confirm.scan.cancelRun')}
        isLoading={canceling}
        handleConfirm={() => void cancelRun()}
      />
      <DetailSheet
        open={!!runId}
        onOpenChange={onOpenChange}
        // Room for the run flow: three steps side by side.
        width="2xl"
        panel={tab}
        tabs={
          <DetailTabs
            tabs={[
              { value: 'overview', label: t('scans.runDetail.overview') },
              { value: 'log', label: t('scans.runLog.title') },
            ]}
            value={tab}
            onValueChange={setTab}
          />
        }
        header={
          <DetailHeader
            title={
              run && !isScanRun
                ? t('scans.runDetail.kindRun', undefined, { kind: runKindLabel(run.kind, t) })
                : t('scans.runDetail.scanRun')
            }
            badges={
              run ? (
                <>
                  <RunStatusBadge
                    status={run.status}
                    note={runTargetNote(run, t)}
                    result={run.result}
                  />
                  <IntensityBadge intensity={run.intensity} />
                </>
              ) : undefined
            }
            meta={[
              run?.started_at
                ? t('scans.runDetail.started', undefined, { time: formatTime(run.started_at) })
                : null,
              // The run's summary in the header's facts line, each label beside
              // its value: in the body it put every fact on a row of its own
              // above the sections. The findings count opens the findings this
              // run reported. Duration and deadline live here only.
              run ? (
                <Link
                  key="findings"
                  href={seenByFindingsHref('seen_in_run_id', run.id)}
                  className="underline-offset-2 hover:underline"
                  data-testid="run-reported-findings"
                  aria-label={t('scans.runDetail.reportedFindings', 'Findings this run reported')}
                >
                  <MetaItem label={t('scans.runDetail.findings')}>
                    {formatNumber(run.total_findings)}
                  </MetaItem>
                </Link>
              ) : null,
              progress ? (
                <MetaItem key="tasks" label={t('scans.runDetail.tasks')}>
                  {progress.label}
                </MetaItem>
              ) : null,
              duration ? (
                <MetaItem key="duration" label={t('scans.runDetail.duration')}>
                  {duration}
                </MetaItem>
              ) : null,
              deadline?.relative ?? null,
            ]}
            menu={
              runId
                ? [
                    {
                      label: t('scans.runDetail.copyId'),
                      icon: Hash,
                      onSelect: () => {
                        copyToClipboard(runId)
                        toast.success(t('scans.runDetail.idCopied'))
                      },
                    },
                    ...(canCancel
                      ? [
                          {
                            label: t('confirm.scan.cancelRun'),
                            icon: XCircle,
                            destructive: true,
                            separatorBefore: true,
                            onSelect: () => setConfirmCancel(true),
                          },
                        ]
                      : []),
                  ]
                : []
            }
            onClose={() => onOpenChange(false)}
          />
        }
      >
        {error ? (
          <ErrorState
            title={t('scans.runDetail.runNoun')}
            error={error}
            onRetry={() => void mutate()}
          />
        ) : isLoading || !run ? (
          <div className="space-y-3">
            <Skeleton className="h-6 w-1/3" />
            <Skeleton className="h-24 w-full" />
          </div>
        ) : tab === 'log' ? (
          <RunLogTab key={run.id} runId={run.id} refreshInterval={runRefreshInterval(run)} />
        ) : (
          <div className="space-y-5">
            <NamesHidden
              count={run.names_hidden}
              text={run.text_hidden}
              rule={run.selection?.rule}
            />
            {(run.error_message || (run.status === 'blocked' && blockedReason)) && (
              <DetailCallout
                tone={runOutcomeCallout(run.status, t).tone}
                icon={CircleAlert}
                title={
                  run.status === 'blocked' && blockedReason
                    ? t('scans.runDetail.blockedWhy', 'Blocked: {reason}', {
                        reason: lowerFirst(blockedReason),
                      })
                    : runOutcomeCallout(run.status, t).title
                }
              >
                {/* Sensor and tool output can shape this text: control and
                  direction characters are shown as escapes, never applied.
                  A blocked run's reason is the title; the message follows only
                  when it says more than that. */}
                {(blockedMessage ?? '') !== '' && (
                  <span dir="auto" className="block break-words [unicode-bidi:isolate]">
                    {blockedMessage}
                  </span>
                )}
                {run.refusal_code && (
                  <span className="mt-1 block font-mono text-meta text-muted-foreground">
                    {toDisplayText(run.refusal_code)}
                  </span>
                )}
              </DetailCallout>
            )}

            {findingId && (
              <p className="text-sm">
                <Link
                  href={`/findings/${encodeURIComponent(findingId)}`}
                  className="font-medium underline-offset-2 hover:underline"
                >
                  {t('scans.runDetail.aboutFinding')}
                </Link>
              </p>
            )}

            <DetailSections>
              {/* The run's tasks first: what the run is doing, before its map,
                stages and timeline. */}
              <DetailSection title={t('scans.runDetail.tasks')} count={run.task_summary?.total}>
                {run.tasks && run.tasks.length > 0 ? (
                  <RunTasksTable
                    runId={run.id}
                    tasks={run.tasks}
                    total={run.task_summary?.total ?? run.tasks.length}
                    nextCursor={run.tasks_truncated ? run.tasks_next_cursor : undefined}
                  />
                ) : (
                  <p className="text-sm text-muted-foreground">{t('scans.runDetail.noTasks')}</p>
                )}
              </DetailSection>
              <RunReceiptSection
                runId={run.id}
                runState={
                  isRunInProgress(run)
                    ? 'running'
                    : run.status === 'completed'
                      ? 'settled'
                      : 'incomplete'
                }
              />
              {run.zone_split && (
                <DetailSection title={t('scans.runZoneSplit.title')}>
                  <RunZoneSplitPanel split={run.zone_split} parentRunId={run.parent_run_id} />
                </DetailSection>
              )}
              {(run.scan_run_steps?.length ?? 0) > 0 && (
                <DetailSection title={t('scans.runDetail.runMap')}>
                  <RunMap
                    runId={run.id}
                    refreshInterval={runRefreshInterval(run)}
                    tasks={run.tasks}
                    tasksTruncated={run.tasks_truncated}
                    runKind={run.kind}
                  />
                </DetailSection>
              )}
              {isScanRun && (
                <DetailSection title={t('scans.runDetail.stages')}>
                  <RunStageLanes
                    runId={run.id}
                    refreshInterval={runRefreshInterval(run)}
                    settled={!isRunInProgress(run)}
                    steps={run.scan_run_steps}
                  />
                </DetailSection>
              )}
              {stepsWithSentWith(run.scan_run_steps).length > 0 && (
                <DetailSection title={t('scans.runDetail.sentWith', 'Sent with')}>
                  <RunSentWith steps={stepsWithSentWith(run.scan_run_steps)} />
                </DetailSection>
              )}
              {(run.window_waits?.waiting_count ?? 0) > 0 && (
                <DetailSection title={t('scans.runDetail.scanWindows')}>
                  <WindowWaits
                    waitingCount={run.window_waits?.waiting_count}
                    waiting={run.window_waits?.waiting}
                    nextOpenAt={run.window_waits?.next_open_at}
                  />
                </DetailSection>
              )}
              {run.selection && (
                <DetailSection title={t('scans.runDetail.targetsChosen')}>
                  <RunSelectionFacts run={run} />
                </DetailSection>
              )}
              {canReadWhy && (
                <DetailSection title={t('scans.why.title', 'Why this was allowed')}>
                  <RunScopeDecisions runId={run.id} />
                </DetailSection>
              )}
              <DetailSection title={t('scans.runDetail.timeline')}>
                <RunTimeline runId={run.id} refreshInterval={runRefreshInterval(run)} />
              </DetailSection>
              {isScanRun && (
                <DetailSection title={t('scans.runDetail.dispatch')}>
                  {run.dispatch ? (
                    <RunDispatchPanel dispatch={run.dispatch} inProgress={isRunInProgress(run)} />
                  ) : (
                    <p className="text-sm text-muted-foreground">
                      {t('scans.runDetail.noDispatch')}
                    </p>
                  )}
                </DetailSection>
              )}
              <DetailSection title={t('scans.runDetail.timing')}>
                <DetailFieldGrid>
                  {run.scheduled_for && (
                    <DetailField label={t('scans.runDetail.scheduledFor')}>
                      {formatTime(run.scheduled_for)}
                    </DetailField>
                  )}
                  <DetailField label={t('scans.runDetail.startedLabel')}>
                    {formatTime(run.started_at)}
                  </DetailField>
                  <DetailField label={t('scans.runDetail.completed')}>
                    {formatTime(run.completed_at)}
                  </DetailField>
                  {deadline && (
                    <DetailField label={t('scans.runDetail.deadline')} full>
                      <span>
                        {formatTime(deadline.at)}
                        {deadline.relative && `, ${deadline.relative}`}
                      </span>
                      <span className="text-muted-foreground block text-meta">
                        {deadline.reason}
                      </span>
                    </DetailField>
                  )}
                  {runId && (
                    <DetailField label={t('scans.runDetail.runId')} full>
                      <DetailCopyId id={runId} label={t('scans.runDetail.runId')} />
                    </DetailField>
                  )}
                </DetailFieldGrid>
              </DetailSection>
            </DetailSections>
          </div>
        )}
      </DetailSheet>
    </>
  )
}
