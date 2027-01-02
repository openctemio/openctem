'use client'

/** Small shared pieces of the remediation hub: state, deadline, progress. */

import { useTranslation } from '@/context/i18n-provider'
import { EmptyDue } from '@/features/shared/components/empty-due'
import { TonePill } from '@/features/shared/components/tone-pill'
import { StatusChip } from '@/features/shared/components/status-chip'
import { ProgressCell } from '@/features/shared/components/progress-cell'
import { ClampedText } from '@/features/shared/components/clamped-text'
import { nameOrUntitled } from '@/lib/display-name'
import Link from '@/components/link'
import { cn } from '@/lib/utils'
import { useRemediationCampaign } from '@/features/remediation/api/use-remediation-campaigns'
import type { RemediationTask, TaskPlaceInfo, TaskState } from '../api/types'
import { DEADLINE_TONE, deadlineStatus, progressParts } from '../lib/hub'
import { formatDate } from '@/lib/app-locale'

export function useTaskStateLabel() {
  const { t } = useTranslation()
  return (s: TaskState) => t(`remediationHub.state.${s}`)
}

/** A task state from the one status registry (lib/status-tones.ts). */
export function TaskStatePill({ state, className }: { state: TaskState; className?: string }) {
  const { t } = useTranslation()
  return (
    <StatusChip
      domain="remediationTask"
      value={state}
      title={t(`remediationHub.stateHint.${state}`)}
      className={className}
    />
  )
}

/** The task deadline with its status, and what set it. */
export function DeadlinePill({
  task,
  worded = false,
}: {
  task: Pick<RemediationTask, 'deadline' | 'deadline_source'>
  /** Say what the date is ("Overdue since ..."): where no column header or label does. */
  worded?: boolean
}) {
  const { t } = useTranslation()
  const status = deadlineStatus(task.deadline)
  if (status === 'none' || !task.deadline) {
    return <EmptyDue className="text-xs" />
  }
  const date = formatDate(new Date(task.deadline), {
    day: 'numeric',
    month: 'short',
    year: 'numeric',
  })
  return (
    <TonePill
      tone={DEADLINE_TONE[status]}
      label={
        worded
          ? t(
              status === 'overdue'
                ? 'remediationHub.deadline.overdueSince'
                : 'remediationHub.deadline.due',
              undefined,
              { date }
            )
          : date
      }
      title={
        task.deadline_source
          ? t(`remediationHub.deadline.source.${task.deadline_source}`)
          : undefined
      }
      state={status}
    />
  )
}

/** Verified / closed / claimed / open as one bar, with an accessible summary. */
export function TaskProgress({
  task,
  className,
}: {
  task: Pick<RemediationTask, 'counts'>
  className?: string
}) {
  const { t } = useTranslation()
  const p = progressParts(task)
  const pct = (n: number) => (p.total ? `${(n / p.total) * 100}%` : '0%')
  const summary = t('remediationHub.progress.summary', undefined, {
    verified: p.verified,
    closed: p.closed,
    claimed: p.claimed,
    open: p.open,
    total: p.total,
  })
  return (
    <div className={cn('min-w-0', className)}>
      <div
        className="bg-muted flex h-2 w-full overflow-hidden rounded-full"
        role="img"
        aria-label={summary}
        title={summary}
      >
        <span className="bg-success" style={{ width: pct(p.verified) }} />
        <span className="bg-muted-foreground/50" style={{ width: pct(p.closed) }} />
        <span className="bg-info" style={{ width: pct(p.claimed) }} />
      </div>
    </div>
  )
}

/** A task's progress in a list or a sheet: "3 of 8 verified" over the stacked bar. */
export function TaskProgressCell({
  task,
  className,
}: {
  task: Pick<RemediationTask, 'counts'>
  className?: string
}) {
  const { t } = useTranslation()
  const p = progressParts(task)
  return (
    <ProgressCell
      className={className}
      max={p.total}
      parts={[
        { value: p.verified, tone: 'success' },
        { value: p.closed, tone: 'muted' },
        { value: p.claimed, tone: 'info' },
      ]}
      caption={t('remediationHub.tasks.verifiedOf', undefined, {
        verified: task.counts.verified,
        total: task.counts.total,
      })}
      label={t('remediationHub.progress.summary', undefined, {
        verified: p.verified,
        closed: p.closed,
        claimed: p.claimed,
        open: p.open,
        total: p.total,
      })}
    />
  )
}

/** The campaign a task belongs to, as a link (its name once it loads). */
export function TaskCampaignLink({
  campaignId,
  inline,
}: {
  campaignId: string
  /** In a row of facts (the page header) rather than a line of its own. */
  inline?: boolean
}) {
  const { t } = useTranslation()
  const { data } = useRemediationCampaign(campaignId)
  const link = (
    <Link href={`/campaigns/${campaignId}`} className="underline">
      {data?.name
        ? t('remediationCampaigns.taskLink.named', undefined, { name: data.name })
        : t('remediationCampaigns.taskLink.unnamed')}
    </Link>
  )
  if (inline) return <span className="min-w-0 text-sm">{link}</span>
  return <p className="mt-1 text-xs">{link}</p>
}

/**
 * Where a task is, on one line: `payments-api, src/auth/token.ts:42`. A long
 * path is cut before its file name, so the file and line are always readable.
 */
export function TaskPlace({ place, className }: { place?: TaskPlaceInfo; className?: string }) {
  const { t } = useTranslation()
  if (!place) return null
  const name = nameOrUntitled(place.asset_name, t)
  let head = name
  let dir = ''
  let file = ''
  if (place.assets > 1) {
    head = t('remediationHub.place.moreAssets', undefined, { name, count: place.assets - 1 })
  } else if (place.files > 1) {
    head = t('remediationHub.place.files', undefined, { name, count: place.files })
  } else if (place.file_path) {
    const cut = place.file_path.lastIndexOf('/') + 1
    head = `${name}, `
    dir = place.file_path.slice(0, cut)
    file = place.file_path.slice(cut) + (place.line ? `:${place.line}` : '')
  }
  return (
    <div
      className={cn(
        'text-muted-foreground flex min-w-0 flex-wrap items-center gap-x-2 text-xs',
        className
      )}
    >
      <span
        // name-row-ok: one path, cut before its file name, so the end stays readable
        data-slot="task-place"
        data-cut-tooltip
        className="flex max-w-full min-w-0 whitespace-pre [unicode-bidi:isolate]"
        title={head + dir + file}
      >
        {/* The folders give way first: the repository and the file tell rows apart. */}
        <span className={cn('min-w-0 truncate', file && 'me-1')}>{head}</span>
        {dir && <span className="min-w-0 shrink-[999] truncate">{dir}</span>}
        {file && (
          <span data-slot="task-place-file" className="max-w-full shrink-0 truncate">
            {file}
          </span>
        )}
      </span>
      {place.sample_key && <span className="shrink-0">{t('remediationHub.place.sampleKey')}</span>}
    </div>
  )
}

/** The second line of a task row: where it is, or else the fix's own name. */
export function TaskSubline({
  task,
}: {
  task: Pick<RemediationTask, 'place' | 'title' | 'action_title'>
}) {
  if (task.place) return <TaskPlace place={task.place} />
  if (!task.action_title || task.action_title === task.title) return null
  return <div className="text-muted-foreground truncate text-xs">{task.action_title}</div>
}

/** What the people on a task wrote about it: plain text, four lines then "Show more". */
export function TaskDescription({ text, className }: { text?: string; className?: string }) {
  if (!text?.trim()) return null
  return (
    <ClampedText
      as="div"
      lines={4}
      keepLines
      anywhere
      className={cn('text-muted-foreground text-sm', className)}
    >
      {text}
    </ClampedText>
  )
}
