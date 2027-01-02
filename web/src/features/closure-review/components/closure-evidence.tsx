'use client'

import { TonePill } from '@/features/shared/components/tone-pill'
import { useTranslation } from '@/context/i18n-provider'
import { toDisplayText } from '@/lib/untrusted-text'
import { formatLocalized, formatRelative } from '@/lib/format-date'

import type { ClosureEvidence as Evidence } from '../types'

export const METHOD_LABEL: Record<string, string> = {
  covered_scan: 'Scan checked the asset',
  ci_default_branch: 'Default-branch scan',
  retest: 'Retest',
  retest_verified: 'Retest confirmed the fix',
  claimed_fix_scan: 'Fix reported, scan agrees',
  source_reported: 'Reported fixed by its source',
  obsolete_asset: 'Asset gone',
}

/** The tool that looked, as plain capped text ('' when unknown). */
export function closureTool(evidence: Evidence): string {
  return toDisplayText(String(evidence.tool ?? evidence.scanner ?? ''), 60)
}

/** The scan (or command) behind the close, as plain capped text ('' when unknown). */
export function closureScanId(evidence: Evidence): string {
  return toDisplayText(String(evidence.command_id ?? evidence.scan_id ?? ''), 64)
}

/**
 * The tools behind "only an idle tool still sees it": those that no longer see
 * the finding, and those without a run for long. Null for other proposals.
 */
function idleTools(evidence: Evidence) {
  if (evidence.reason !== 'other_tools_idle') return null
  const list = (v: unknown): unknown[] => (Array.isArray(v) ? v.slice(0, 5) : [])
  const stopped = list(evidence.stopped_tools).map((x) => toDisplayText(String(x), 60))
  const tools = list(evidence.idle_tools).flatMap((x) => {
    const o = x as { tool?: unknown; last_run?: unknown } | null
    return typeof o?.tool === 'string' && typeof o.last_run === 'string'
      ? [{ tool: toDisplayText(o.tool, 60), lastRun: o.last_run }]
      : []
  })
  return stopped.length > 0 && tools.length > 0 ? { stopped, tools } : null
}

/**
 * Why a finding can close, in one sentence: the method, or for a finding only
 * an idle tool still sees, which tools stopped and when the others last ran.
 */
export function closureWhy(
  t: ReturnType<typeof useTranslation>['t'],
  locale: ReturnType<typeof useTranslation>['locale'],
  method: string,
  evidence: Evidence
): string {
  const idle = idleTools(evidence)
  if (!idle) return t(`findings.closureReview.method.${method}`, METHOD_LABEL[method] ?? method)
  return [
    t('findings.closureReview.stoppedTools', '{tools} no longer sees it', {
      tools: idle.stopped.join(', '),
    }),
    ...idle.tools.map((x) =>
      t('findings.closureReview.idleTool', '{tool} last ran here on {date}', {
        tool: x.tool,
        date: formatLocalized(x.lastRun, locale),
      })
    ),
  ].join('; ')
}

/**
 * Why the platform wants to close (or closed) a finding: the method and the
 * look behind it (tool, scan, when). Shared by Ready to close and Recently
 * auto-closed. Evidence values come from the scan record: plain text, capped.
 */
export function ClosureEvidence({
  method,
  evidence,
  at,
}: {
  method: string
  evidence: Evidence
  /** When the qualified look happened. */
  at?: string
}) {
  const { t, locale } = useTranslation()
  const tool = closureTool(evidence)
  const scan = closureScanId(evidence)
  return (
    <div className="grid gap-1 text-sm">
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="font-medium">{closureWhy(t, locale, method, evidence)}</span>
        {tool && <span className="text-muted-foreground">{tool}</span>}
        {evidence.held === true && (
          <TonePill
            tone="warning"
            label={t('findings.closureReview.held', 'Held for review')}
            title={t(
              'findings.closureReview.heldHint',
              'Many findings vanished in one scan, so nothing closed automatically.'
            )}
          />
        )}
      </div>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-xs text-muted-foreground">
        {at && (
          <span title={formatLocalized(at, locale, { time: true })}>
            {t('findings.closureReview.lookedAt', 'Scanned {when}', {
              when: formatRelative(at, '—', locale),
            })}
          </span>
        )}
        {scan && (
          <span className="font-mono" title={scan}>
            {t('findings.closureReview.scan', 'Scan {id}', { id: scan.slice(0, 8) })}
          </span>
        )}
      </div>
    </div>
  )
}
