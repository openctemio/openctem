'use client'

import { ranWithLines } from '../lib/ran-with'
import useSWR from 'swr'
import { useTranslation } from '@/context/i18n-provider'
import { X } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { get } from '@/lib/api/client'
import { scanRunEndpoints } from '@/lib/api/endpoints'
import type { RunMapNode, RunStepOutputs, RunTask } from '@/lib/api/generated'
import { toDisplayText } from '@/lib/untrusted-text'
import { nodeBadgeLines, outputsByType, outputsDeltaLabel, stepTasks } from '../lib/run-map'
import { runResultHelp } from '../lib/run-display'
import { RunTasksTable } from './run-tasks-table'
import { StepFailureHelp, StepOutcome } from './code-help'
import { FAILURE_FIX, SENSOR_TEXT_CODES } from '../lib/placement-help'
import { formatNumber } from '@/lib/app-locale'

const PREVIEW_LIMIT = 20

/**
 * The step's own message is the sensor's or the tool's text: shown for the
 * codes that carry it, and for a code this console does not know. A known
 * code is explained by its help and the structured outcome instead of the
 * English summary.
 */
function showSensorText(code: string | undefined): boolean {
  return !code || SENSOR_TEXT_CODES.has(code) || !(code in FAILURE_FIX)
}

/**
 * What a completed step concluded when that is more than "done": the reason
 * in plain words and what to do. No class or code chip: nothing failed.
 */
function StepResult({ result }: { result: { kind?: string; code?: string } }) {
  const { t } = useTranslation()
  const help = runResultHelp(result, t)
  return (
    <div className="space-y-0.5" data-slot="step-result">
      <p className="font-medium text-foreground">{help.headline}</p>
      <p className="text-foreground">{help.text}</p>
      <p>{help.fix}</p>
    </div>
  )
}

/** Map states whose reason is the step's error code. */
const FAILED_STATES = new Set(['failed', 'partial', 'skipped', 'canceled'])

/**
 * One step of the run map, opened by clicking it: its state and why, its
 * error, what it produced by asset type and its own tasks (with their logs).
 * Tasks come from the run read (its first page): when the run has more, a
 * note says this step's list may be partial.
 */
export function RunStepPanel({
  runId,
  node,
  tasks,
  tasksTruncated,
  runKind,
  onClose,
}: {
  runId: string
  node: RunMapNode
  tasks?: RunTask[]
  tasksTruncated?: boolean
  /** The run's kind: a retest produces a verdict, not assets. */
  runKind?: string
  onClose: () => void
}) {
  const { t } = useTranslation()
  const key = node.step_key ?? ''
  const mine = stepTasks(tasks, key)
  const outputs = outputsByType(node)
  const [state, ...counts] = nodeBadgeLines(node, t)
  const delta = outputsDeltaLabel(node, t)
  const ranWith = ranWithLines(node.ran_with, t)
  const ignoredKeys = (node.ran_with?.sensor_ignored_keys ?? []).map(toDisplayText)
  // A sample of what the step produced, new ones first; only once it
  // produced something (in the caller's scope).
  const produced = (node.outputs?.total ?? 0) > 0
  const { data: preview, error: previewError } = useSWR<RunStepOutputs>(
    produced && key ? scanRunEndpoints.stepOutputs(runId, key, PREVIEW_LIMIT) : null,
    (url: string) => get<RunStepOutputs>(url),
    { revalidateOnFocus: false }
  )
  const result = node.result
  const verdictStep = runKind === 'retest' || !!result
  const listed = preview?.outputs ?? []
  const more = (preview?.total ?? 0) - listed.length

  return (
    <section
      aria-label={t('scans.step.panel', undefined, { name: node.name || key })}
      className="space-y-3 rounded-md border bg-card p-3 text-sm"
    >
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <h4 className="truncate font-medium">{node.name || key}</h4>
          {node.tool ? <p className="text-xs text-muted-foreground">{node.tool}</p> : null}
        </div>
        <Button variant="ghost" size="icon" aria-label={t('scans.step.close')} onClick={onClose}>
          <X className="h-4 w-4" />
        </Button>
      </div>

      <div className="space-y-1 text-xs text-muted-foreground">
        <p>{state}</p>
        {counts.map((line) => (
          <p key={line}>{line}</p>
        ))}
        {result ? <StepResult result={result} /> : null}
        {!result && node.reason && FAILED_STATES.has(node.state ?? '') ? (
          <StepFailureHelp code={node.reason} errorClass={node.error_class} />
        ) : null}
        {node.state === 'skipped' && node.skip_reason ? (
          <div data-slot="step-skip-reason">
            <p className="font-medium text-foreground">{t('scans.step.skipReason')}</p>
            <p className="whitespace-pre-wrap">{toDisplayText(node.skip_reason)}</p>
          </div>
        ) : null}
        <StepOutcome outcome={node.outcome} />
        {ranWith.length > 0 || ignoredKeys.length > 0 ? (
          <div data-slot="step-ran-with">
            <p className="font-medium text-foreground">{t('scans.ranWith.title')}</p>
            {ranWith.map((l) => (
              <p key={l}>{l}</p>
            ))}
            {ignoredKeys.length > 0 ? (
              <p>{t('scans.ranWith.ignored', undefined, { keys: ignoredKeys.join(', ') })}</p>
            ) : null}
          </div>
        ) : null}
        {node.error_message && showSensorText(node.reason) ? (
          <div>
            <p className="font-medium text-foreground">{t('scans.step.sensorMessage')}</p>
            <p className="whitespace-pre-wrap text-destructive">
              {toDisplayText(node.error_message)}
            </p>
          </div>
        ) : null}
      </div>

      <div>
        <h5 className="mb-1 text-xs font-medium text-muted-foreground">
          {t('scans.step.outputs')}
        </h5>
        {outputs.length === 0 ? (
          <p className="text-xs text-muted-foreground">
            {verdictStep ? t('scans.step.noAssetsRetest') : t('scans.step.noAssets')}
          </p>
        ) : (
          <ul className="grid grid-cols-2 gap-x-4 text-xs">
            {outputs.map(([type, count]) => (
              <li key={type} className="flex justify-between">
                <span>{type.replace(/_/g, ' ')}</span>
                <span className="tabular-nums">{formatNumber(count)}</span>
              </li>
            ))}
          </ul>
        )}
        {delta ? (
          <p className="mt-1 text-xs text-muted-foreground">
            {t('scans.step.compared', undefined, { delta })}
          </p>
        ) : null}
        {previewError ? (
          <p className="mt-1 text-xs text-muted-foreground">{t('scans.step.outputsFailed')}</p>
        ) : listed.length > 0 ? (
          <ul aria-label={t('scans.step.outputs')} className="mt-2 space-y-0.5 text-xs">
            {listed.map((o) => (
              <li key={o.asset_id} className="flex items-center gap-2">
                <span className="min-w-0 flex-1 truncate" title={toDisplayText(o.name)}>
                  {toDisplayText(o.name)}
                </span>
                <span className="text-muted-foreground">{(o.type ?? '').replace(/_/g, ' ')}</span>
                {o.new ? (
                  <Badge variant="secondary" className="px-1 py-0 text-meta">
                    {t('scans.step.new')}
                  </Badge>
                ) : null}
              </li>
            ))}
            {more > 0 ? (
              <li className="text-muted-foreground">
                {t('scans.step.andMore', undefined, { count: more })}
              </li>
            ) : null}
          </ul>
        ) : null}
      </div>

      <div>
        <h5 className="mb-1 text-xs font-medium text-muted-foreground">{t('scans.step.tasks')}</h5>
        {mine.length === 0 ? (
          <p className="text-xs text-muted-foreground">
            {tasksTruncated ? t('scans.step.notLoaded') : t('scans.step.noTask')}
          </p>
        ) : (
          <>
            <RunTasksTable runId={runId} tasks={mine} total={mine.length} />
            {tasksTruncated ? (
              <p className="mt-1 text-xs text-muted-foreground">{t('scans.step.maybeMore')}</p>
            ) : null}
          </>
        )}
      </div>
    </section>
  )
}
