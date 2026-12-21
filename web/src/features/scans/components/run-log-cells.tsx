'use client'

import { useTranslation } from '@/context/i18n-provider'
import { EmptyCell } from '@/features/shared/components/empty-cell'
import type { DataTableColumnMeta } from '@/features/shared/components/data-table/column-meta'
import type { RunLogTask } from '@/lib/api/generated'
import { formatDateTime, formatNumber } from '@/lib/app-locale'
import { toolDisplayLabel } from '@/lib/tool-display-name'
import { toDisplayText } from '@/lib/untrusted-text'
import { formatLogTime, leftFrom, timeZoneLabel } from '../lib/run-log'

/** The cells the run log tab and the "Was this us?" lookup share. */

/** Sizing of a time column: never narrower than its time. */
export const LOG_TIME_SIZE = {
  minWidth: 136,
  sizeReason: 'a cut time loses its seconds, the part that is compared with another log',
} satisfies DataTableColumnMeta

export function LogTime({ value }: { value?: string | null }) {
  const { t } = useTranslation()
  if (!value) return <EmptyCell title={t('common.notRecorded', 'Not recorded')} />
  return (
    <time
      dateTime={value}
      title={`${formatDateTime(value, { dateStyle: 'medium', timeStyle: 'medium' })} (${timeZoneLabel(value)})`}
      className="whitespace-nowrap tabular-nums"
    >
      {formatLogTime(value)}
    </time>
  )
}

/** Names the time zone of every time on the view, once. */
export function LogTimeZone({ from, to }: { from?: string | null; to?: string | null }) {
  const { t } = useTranslation()
  return (
    <p className="text-meta text-muted-foreground" data-testid="run-log-time-zone">
      {t('scans.runLog.timeZone', undefined, { zone: timeZoneLabel(from, to) })}
    </p>
  )
}

export function LogTool({ task }: { task: Pick<RunLogTask, 'tool' | 'tool_version'> }) {
  const { t } = useTranslation()
  if (!task.tool) return <EmptyCell title={t('common.notRecorded', 'Not recorded')} />
  return (
    <span className="whitespace-nowrap">
      {toDisplayText(toolDisplayLabel(task.tool, t), 60)}
      {task.tool_version && (
        <span className="ms-1.5 text-muted-foreground">{toDisplayText(task.tool_version, 40)}</span>
      )}
    </span>
  )
}

export function LogSensor({ task }: { task: Pick<RunLogTask, 'via' | 'sensor_name'> }) {
  const { t } = useTranslation()
  const name =
    task.via === 'shared' ? t('scans.tasks.platformScanning') : toDisplayText(task.sensor_name, 120)
  if (!name) return <EmptyCell title={t('common.notRecorded', 'Not recorded')} />
  return (
    <span className="block truncate" title={name}>
      {name}
    </span>
  )
}

export function LogLeftFrom({
  task,
}: {
  task: Pick<RunLogTask, 'via' | 'seen_address' | 'exit_addresses'>
}) {
  const { t } = useTranslation()
  const from = leftFrom(task, t)
  if (!from.text) return <EmptyCell title={t('common.notRecorded', 'Not recorded')} />
  return (
    <span
      className={
        from.addresses.length > 0 ? 'block truncate font-mono text-xs' : 'text-muted-foreground'
      }
      title={from.text}
    >
      {from.text}
    </span>
  )
}

export function LogCount({ value }: { value?: number }) {
  return <span className="tabular-nums">{formatNumber(value ?? 0)}</span>
}
