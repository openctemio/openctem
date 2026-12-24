'use client'

/**
 * What an upload or a scan run did to the organization's findings (RFC-122
 * receipts): new, still detected, reopened, closed, untouched, skipped and
 * failed, and whether its coverage could close anything. Token classes only;
 * the label carries the meaning, never colour alone.
 */

import { useTranslation } from '@/context/i18n-provider'
import Link from '@/components/link'
import { Skeleton } from '@/components/ui/skeleton'
import { RelativeTime } from '@/features/shared/components/relative-time'
import { DetailSection } from '@/features/shared/components/detail-sheet'
import { KeyValueList } from '@/features/shared/components/text-layout'
import { cn } from '@/lib/utils'
import { formatNumber } from '@/lib/app-locale'
import {
  RECEIPT_OUTCOME_CODES,
  receiptOutcomeLabel,
  unaccountedFindings,
} from '@/features/shared/lib/receipt-outcomes'
import {
  useFindingReceipts,
  useReceipts,
  type FindingReceipt,
  type ReceiptResponse,
} from '../api/receipts-api'

type T = ReturnType<typeof useTranslation>['t']

/** Where the thing a receipt describes stands: a run still reporting, one that ended short, or settled. */
export type ReceiptRunState = 'running' | 'incomplete' | 'settled'

function Cell({
  label,
  value,
  tone,
  pending,
}: {
  label: string
  value: number | null
  tone?: 'danger'
  /** Text shown instead of the figure while it is not known yet. */
  pending?: string
}) {
  return (
    <div className="rounded-md border p-2">
      <div className="text-muted-foreground text-xs">{label}</div>
      <div
        className={cn(
          pending ? 'text-muted-foreground text-xs' : 'text-sm font-medium tabular-nums', // anatomy-ok: the pending note replaces the figure
          tone === 'danger' && value ? 'text-destructive' : undefined
        )}
      >
        {pending ?? (value === null ? '—' : formatNumber(value))}
      </div>
    </div>
  )
}

/** The counts of one receipt and what its coverage means. */
export function ReceiptSummary({
  receipt,
  runState = 'settled',
}: {
  receipt: ReceiptResponse
  runState?: ReceiptRunState
}) {
  const { t } = useTranslation()
  const c = receipt.counts
  const running = runState === 'running'
  const full = receipt.coverage?.type === 'full'
  const noFindingsYet =
    running &&
    !c?.created &&
    !c?.updated &&
    !c?.reactivated &&
    !c?.closed &&
    !c?.skipped &&
    !c?.failed
  const reports = receipt.reports ?? 0
  const received = receipt.received ?? 0
  const assetsCreated = receipt.assets?.created ?? 0
  const assetsUpdated = receipt.assets?.updated ?? 0
  // DNS answers inside a shared provider range, recorded on the name (research/531).
  const onName = receipt.assets?.recorded_on_name ?? 0
  const unaccounted = unaccountedFindings(
    received,
    {
      created: c?.created ?? 0,
      stillDetected: c?.updated ?? 0,
      reopened: c?.reactivated ?? 0,
      suppressed: c?.suppressed ?? 0,
      failed: c?.failed ?? 0,
      skipped: c?.skipped ?? 0,
    },
    receipt.outcomes
  )
  const hasActivity = reports > 0 || received > 0 || assetsCreated > 0 || assetsUpdated > 0
  return (
    <div className="space-y-2" data-testid="receipt-summary">
      {hasActivity ? (
        <p className="text-muted-foreground text-xs tabular-nums" data-testid="receipt-activity">
          {t(
            'findings.receipts.activity',
            '{reports} reports and {received} findings received, {assetsCreated} assets created, {assetsUpdated} assets updated',
            { reports, received, assetsCreated, assetsUpdated }
          )}
        </p>
      ) : null}
      {onName > 0 ? (
        <p className="text-muted-foreground text-xs tabular-nums" data-testid="receipt-on-name">
          {t(
            'findings.receipts.onName',
            '{count, plural, one {# provider address recorded on its name} other {# provider addresses recorded on their names}}',
            { count: onName }
          )}
        </p>
      ) : null}
      {noFindingsYet ? (
        <p className="text-sm" data-testid="receipt-no-findings-yet">
          {t('findings.receipts.noFindingsYet', 'No findings yet')}
        </p>
      ) : (
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
          <Cell label={t('findings.receipts.created', 'New')} value={c?.created ?? 0} />
          <Cell label={t('findings.receipts.updated', 'Still detected')} value={c?.updated ?? 0} />
          <Cell
            label={t('findings.receipts.reactivated', 'Reopened')}
            value={c?.reactivated ?? 0}
          />
          <Cell label={t('findings.receipts.closed', 'Closed')} value={c?.closed ?? 0} />
          <Cell
            label={t('findings.receipts.untouched', 'Untouched')}
            value={c?.untouched === undefined || c?.untouched === null ? null : c.untouched}
            pending={
              running
                ? t('findings.receipts.pendingUntilEnd', 'Counted when the run finishes')
                : undefined
            }
          />
          <Cell label={t('findings.receipts.skipped', 'Skipped')} value={c?.skipped ?? 0} />
          <Cell
            label={t('findings.receipts.suppressed', 'Closed on arrival by a rule')}
            value={c?.suppressed ?? 0}
          />
          <Cell
            label={t('findings.receipts.failed', 'Failed')}
            value={c?.failed ?? 0}
            tone="danger"
          />
        </div>
      )}
      <ReceiptOutcomes outcomes={receipt.outcomes} />
      {!running && unaccounted > 0 ? (
        <p className="text-muted-foreground text-xs tabular-nums" data-testid="receipt-unaccounted">
          {t(
            'findings.receipts.unaccounted',
            '{count} received findings are not explained by the counts above: this receipt was written before every outcome was counted.',
            { count: unaccounted }
          )}
        </p>
      ) : null}
      <ReceiptClosing closing={receipt.closing} />
      <p className="text-muted-foreground text-xs">
        {running
          ? t(
              'findings.receipts.runningNote',
              'Counts update as results arrive. Open findings of its scope that it did not report can be closed only when its tasks finish with full coverage.'
            )
          : full && runState === 'incomplete'
            ? t(
                'findings.receipts.coverageIncompleteRun',
                'The run did not complete: only tasks that finished cleanly with full coverage could close findings, so Closed is what was closed.'
              )
            : full
              ? t(
                  'findings.receipts.coverageFull',
                  'Full coverage of its scope: open findings of that scope it did not report could be closed.'
                )
              : t(
                  'findings.receipts.coveragePartial',
                  'Partial coverage: it closes nothing, so untouched is not counted.'
                )}
        {!running && full && receipt.coverage?.note === 'held'
          ? ' ' +
            t(
              'findings.receipts.held',
              'The close was held for review: it would have closed too large a share of the open findings.'
            )
          : ''}
        {!running && full && receipt.coverage?.note === 'proposed'
          ? ' ' +
            t(
              'findings.receipts.proposed',
              'The close waits in Ready to close: the organization’s closing mode asks a person to confirm it.'
            )
          : ''}
        {!full && receipt.coverage?.note === 'incomplete'
          ? ' ' +
            t(
              'findings.receipts.incomplete',
              'Full coverage was declared, but a file failed, a record was skipped or the upload was cut short, so nothing was closed.'
            )
          : ''}
        {!full && receipt.coverage?.note === 'scope_changed'
          ? ' ' +
            t(
              'findings.receipts.scopeChanged',
              'Full coverage was declared, but an asset left your scope before the close, so nothing was closed.'
            )
          : ''}
        {receipt.actions_truncated
          ? ' ' +
            t(
              'findings.receipts.truncated',
              'Only the first 50,000 findings are listed one by one; the counts are complete.'
            )
          : ''}
      </p>
    </div>
  )
}

/** What a scan file's own coverage closed (ingestreceipt.Closing). */
type Closing = NonNullable<ReceiptResponse['closing']>

/** Closed reasons, then kept reasons, as the API sends them, in display order. */
const CLOSED_CODES = ['not_in_scan', 'compliance_passed'] as const
const KEPT_CODES = [
  'host_not_finished',
  'local_checks_not_run',
  'check_not_run',
  'seen_later',
  'file_incomplete',
  'needs_verify',
  'guard',
] as const

function closedLabel(t: T, code: (typeof CLOSED_CODES)[number]): string {
  switch (code) {
    case 'not_in_scan':
      return t(
        'findings.receipts.closing.closed.not_in_scan',
        'Closed: the check ran and did not find it'
      )
    case 'compliance_passed':
      return t(
        'findings.receipts.closing.closed.compliance_passed',
        'Closed: the compliance check passed'
      )
  }
}

function keptLabel(t: T, code: (typeof KEPT_CODES)[number]): string {
  switch (code) {
    case 'host_not_finished':
      return t(
        'findings.receipts.closing.kept.host_not_finished',
        'Kept: the host scan did not finish'
      )
    case 'local_checks_not_run':
      return t(
        'findings.receipts.closing.kept.local_checks_not_run',
        'Kept: local check, but the scan could not log in'
      )
    case 'check_not_run':
      return t(
        'findings.receipts.closing.kept.check_not_run',
        'Kept: the check was not part of the scan'
      )
    case 'seen_later':
      return t('findings.receipts.closing.kept.seen_later', 'Kept: seen after this scan')
    case 'file_incomplete':
      return t(
        'findings.receipts.closing.kept.file_incomplete',
        'Kept: the file or the upload cannot prove it is gone'
      )
    case 'needs_verify':
      return t(
        'findings.receipts.closing.kept.needs_verify',
        'Kept: closing needs the verify findings permission'
      )
    case 'guard':
      return t(
        'findings.receipts.closing.kept.guard',
        'Kept by a safety rule: critical, known exploited, a secret, a compliance check whose file or finding names no benchmark, last seen by a sensor, or the closing mode'
      )
  }
}

/**
 * What a scan file closed and why the other open findings of its hosts stayed
 * open. Every considered finding has one line: closed, proposed or kept.
 */
export function ReceiptClosing({ closing }: { closing?: Closing | null }) {
  const { t } = useTranslation()
  if (!closing || !closing.considered) return null
  const closed = CLOSED_CODES.filter((code) => (closing.closed?.[code] ?? 0) > 0)
  const kept = KEPT_CODES.filter((code) => (closing.kept?.[code] ?? 0) > 0)
  const rows = [
    ...closed.map((code) => ({
      key: code,
      label: closedLabel(t, code),
      n: closing.closed?.[code] ?? 0,
    })),
    ...(closing.proposed
      ? [
          {
            key: 'proposed',
            label: t('findings.receipts.closing.proposed', 'Waiting in Ready to close'),
            n: closing.proposed,
          },
        ]
      : []),
    ...kept.map((code) => ({ key: code, label: keptLabel(t, code), n: closing.kept?.[code] ?? 0 })),
  ]
  const authFailed = closing.hosts_local_checks_failed ?? 0
  const unfinished = closing.hosts_unfinished ?? 0
  return (
    <div className="space-y-1" data-testid="receipt-closing">
      <p className="text-muted-foreground text-xs font-medium">
        {t(
          'findings.receipts.closing.title',
          '{considered} open findings of the scanned hosts were not in the file',
          { considered: closing.considered }
        )}
      </p>
      <KeyValueList
        size="meta"
        items={rows.map((r) => ({
          key: r.key,
          label: r.label,
          value: (
            <span className="tabular-nums" data-testid={`receipt-closing-${r.key}`}>
              {r.n}
            </span>
          ),
        }))}
      />
      {authFailed > 0 ? (
        <p className="text-muted-foreground text-xs" data-testid="receipt-closing-auth">
          {t(
            'findings.receipts.closing.authFailed',
            'Authentication failed on {count} hosts: local findings there were not closed. Fix the scan credentials and scan again.',
            { count: authFailed }
          )}
        </p>
      ) : null}
      {unfinished > 0 ? (
        <p className="text-muted-foreground text-xs" data-testid="receipt-closing-unfinished">
          {t(
            'findings.receipts.closing.unfinished',
            'The scan did not finish on {count} hosts: their findings were not closed.',
            { count: unfinished }
          )}
        </p>
      ) : null}
    </div>
  )
}

/**
 * Where the received findings went beyond the counts above, so the received
 * figure always reconciles (research 436). Hidden when there is nothing to say.
 */
export function ReceiptOutcomes({ outcomes }: { outcomes?: Record<string, number> }) {
  const { t } = useTranslation()
  const rows = RECEIPT_OUTCOME_CODES.filter((code) => (outcomes?.[code] ?? 0) > 0)
  if (rows.length === 0) return null
  return (
    <div className="space-y-1" data-testid="receipt-outcomes">
      <p className="text-muted-foreground text-xs font-medium">
        {t('findings.receipts.outcomesTitle', 'Where the other findings went')}
      </p>
      <KeyValueList
        size="meta"
        items={rows.map((code) => ({
          key: code,
          label: receiptOutcomeLabel(t, code),
          value: (
            <span className="tabular-nums" data-testid={`receipt-outcome-${code}`}>
              {outcomes?.[code] ?? 0}
            </span>
          ),
        }))}
      />
    </div>
  )
}

/** The latest uploads of the organization (or, without the organization view, yours). */
export function RecentImports() {
  const { t } = useTranslation()
  const { data, isLoading, error } = useReceipts({ sourceKind: 'upload', perPage: 5 })
  if (error) return null
  return (
    <section className="space-y-2" aria-labelledby="recent-imports-title">
      <h3 id="recent-imports-title" className="text-sm font-medium">
        {t('findings.receipts.recentTitle', 'Recent imports')}
      </h3>
      {isLoading ? (
        <Skeleton className="h-12 w-full" />
      ) : (data?.data?.length ?? 0) === 0 ? (
        <p className="text-muted-foreground text-xs">
          {t('findings.receipts.recentEmpty', 'No imports yet.')}
        </p>
      ) : (
        <ul className="divide-y rounded-md border text-sm" data-testid="recent-imports">
          {data?.data?.map((r) => (
            <li key={r.id} className="flex flex-wrap items-center justify-between gap-2 p-2">
              <span className="flex items-center gap-2">
                <RelativeTime date={r.started_at} className="text-xs" />
                {r.format ? <span className="font-mono text-xs">{r.format}</span> : null}
              </span>
              <span className="text-muted-foreground text-xs tabular-nums">
                {t(
                  'findings.receipts.recentLine',
                  '{created} new, {updated} still detected, {closed} closed',
                  {
                    created: r.counts?.created ?? 0,
                    updated: r.counts?.updated ?? 0,
                    closed: r.counts?.closed ?? 0,
                  }
                )}
              </span>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}

/** The receipt of one scan run, shown on the run page; nothing when there is none to show. */
export function RunReceiptSection({
  runId,
  runState = 'settled',
}: {
  runId: string
  runState?: ReceiptRunState
}) {
  const { t } = useTranslation()
  const { data } = useReceipts(
    { sourceKind: 'scan_run', sourceRef: runId, perPage: 1 },
    true,
    runState === 'running' ? 5000 : 0
  )
  const receipt = data?.data?.[0]
  if (!receipt) return null
  return (
    <DetailSection title={t('findings.receipts.runTitle', 'What this run did to findings')}>
      <ReceiptSummary receipt={receipt} runState={runState} />
    </DetailSection>
  )
}

/** The name of the kind of source a receipt came from (upload, scan run, ...). */
export function receiptKindLabel(t: T, kind?: string): string {
  switch (kind) {
    case 'upload':
      return t('findings.receipts.kindUpload', 'Import')
    case 'scan_run':
      return t('findings.receipts.kindScanRun', 'Scan run')
    case 'command':
      return t('findings.receipts.kindCommand', 'Scan task')
    case 'ci_run':
      return t('findings.receipts.kindCiRun', 'CI run')
    case 'connector':
      return t('findings.receipts.kindConnector', 'Connector sync')
    case 'platform':
      return t('findings.receipts.kindPlatform', 'Platform match')
    default:
      return t('findings.receipts.kindSensor', 'Sensor report')
  }
}

function actionLabel(t: T, action?: string): string {
  switch (action) {
    case 'created':
      return t('findings.receipts.actionCreated', 'created it')
    case 'reopened':
      return t('findings.receipts.actionReopened', 'reopened it')
    case 'closed':
      return t('findings.receipts.actionClosed', 'closed it')
    case 'suppressed':
      return t('findings.receipts.actionSuppressed', 'stored it as decided by a rule')
    case 'held':
      return t('findings.receipts.actionHeld', 'held it for review')
    default:
      return t('findings.receipts.actionStillDetected', 'still detected it')
  }
}

/** "Last seen in": the newest upload or run that acted on the finding. */
export function FindingLastSeenIn({ findingId }: { findingId: string }) {
  const { t } = useTranslation()
  const { data } = useFindingReceipts(findingId)
  const last: FindingReceipt | undefined = data?.data?.[0]
  if (!last) return <span className="text-muted-foreground">—</span>
  const label = receiptKindLabel(t, last.source?.kind)
  return (
    <span
      className="flex flex-wrap items-center gap-x-2 gap-y-1"
      data-testid="finding-last-seen-in"
    >
      {last.source?.kind === 'scan_run' && last.source.ref ? (
        <Link
          href={`/scans/runs?run=${encodeURIComponent(last.source.ref)}`}
          className="underline-offset-2 hover:underline"
        >
          {label}
        </Link>
      ) : (
        <span>{label}</span>
      )}
      {last.tool ? <span className="font-mono text-xs">{last.tool}</span> : null}
      <span className="text-muted-foreground">{actionLabel(t, last.action)}</span>
      <RelativeTime date={last.at} className="text-xs" />
    </span>
  )
}
