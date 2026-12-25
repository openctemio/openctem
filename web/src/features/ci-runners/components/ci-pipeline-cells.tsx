'use client'

import { TonePill } from '@/features/shared/components/tone-pill'
import { formatDateTime } from '@/lib/app-locale'
import { toDisplayText } from '@/lib/untrusted-text'
import { cn } from '@/lib/utils'

import { GATE_LABEL, isPipelineStatus, pipelineStatusMeta } from '../lib/pipeline'
import type { CIPipeline } from '../types'
import { useTranslation } from '@/context/i18n-provider'

/**
 * Why a pipeline or run is degraded, one plain sentence per reason (which
 * scanner failed and why, or which runner version to move to). Used by the
 * pipeline drawer and the run detail.
 */
export function HealthLines({ lines, testId }: { lines: string[]; testId?: string }) {
  if (lines.length === 0) return null
  return (
    <ul className="list-disc space-y-1 ps-4" data-testid={testId}>
      {lines.map((line, i) => (
        <li key={i} className="break-words">
          {line}
        </li>
      ))}
    </ul>
  )
}

/** A CI pipeline's status as a pill (the API's combined badge). Never "offline". */
export function PipelineStatusBadge({
  status,
  detail,
  defaultUnjudged,
  className,
}: {
  status?: string
  /** The default branch has no result: "runs on time" is then not good news. */
  defaultUnjudged?: boolean
  detail?: React.ReactNode
  className?: string
}) {
  const { t } = useTranslation()
  const meta = pipelineStatusMeta(status)
  const known = isPipelineStatus(status)
  // Its own words: the grey sign never says the same as the green one.
  if (status === 'fresh' && defaultUnjudged)
    return (
      <TonePill
        tone="muted"
        label={t('scans.ci.status.unjudged.label', 'No default-branch result')}
        title={t(
          'scans.ci.status.unjudged.description',
          'It ran within its expected cadence, but the default branch has no gate result yet.'
        )}
        state={status}
        detail={detail}
        className={className}
      />
    )
  return (
    <TonePill
      tone={meta.tone}
      label={known ? t(`scans.ci.status.${status}.label`, meta.label) : meta.label}
      title={
        known ? t(`scans.ci.status.${status}.description`, meta.description) : meta.description
      }
      state={status}
      detail={detail}
      className={className}
    />
  )
}

/**
 * The default-branch gate in words, coloured only when it fails. Without a
 * result there, the newest result of another branch or of a merge request,
 * named as such.
 */
export function GateLabel({
  gate,
  other,
  className,
}: {
  gate?: string
  other?: CIPipeline['other_gate']
  className?: string
}) {
  const { t } = useTranslation()
  const elsewhere =
    (gate ?? 'none') === 'none' && (other?.gate === 'passing' || other?.gate === 'failing')
      ? other
      : undefined
  const g = elsewhere?.gate ?? gate ?? 'none'
  const branch = toDisplayText(elsewhere?.branch ?? '')
  const words = !elsewhere
    ? GATE_LABEL[g]
      ? t(`scans.ci.gate.${g}`, GATE_LABEL[g])
      : gate
    : elsewhere.request
      ? g === 'failing'
        ? t('scans.ci.gate.failingRequest', 'Failing on a merge request')
        : t('scans.ci.gate.passingRequest', 'Passing on a merge request')
      : !branch // a tag or a detached run
        ? g === 'failing'
          ? t('scans.ci.gate.failingNoBranch', 'Failing on a run without a branch')
          : t('scans.ci.gate.passingNoBranch', 'Passing on a run without a branch')
        : g === 'failing'
          ? t('scans.ci.gate.failingOn', 'Failing on {branch}', { branch })
          : t('scans.ci.gate.passingOn', 'Passing on {branch}', { branch })
  return (
    <span
      className={cn(
        'text-sm break-words',
        g === 'failing'
          ? 'font-medium text-destructive'
          : g === 'passing'
            ? 'text-foreground'
            : 'text-muted-foreground',
        className
      )}
      title={
        elsewhere
          ? t(
              'scans.ci.gate.noDefault',
              'No result for the default branch yet. This one is from {at}.',
              { at: formatDateTime(elsewhere.at) }
            )
          : undefined
      }
    >
      {words}
    </span>
  )
}
