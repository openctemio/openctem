'use client'

/**
 * Dry-run preview dialog for a priority rule.
 *
 * Shows the operator EXACTLY what would happen if this rule became active,
 * without actually re-classifying any finding. The preview is computed by the
 * backend engine (POST /api/v1/priority-rules/dry-run), which evaluates the
 * full predicate set — severity, EPSS, KEV, asset context, compensating
 * controls — the same way a live classification sweep would. The dialog is
 * intentionally decoupled from the persisted rule entity (see {@link DryRunRule})
 * so an in-progress, unsaved form can be previewed too: it sends the current
 * conditions + target class, not a rule id.
 */

import { useEffect, useState } from 'react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogBody,
} from '@/components/ui/dialog'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Skeleton } from '@/components/ui/skeleton'
import { cn } from '@/lib/utils'
import { post } from '@/lib/api/client'
import { PRIORITY_ORDER } from '@/lib/priority-colors'
import { PriorityClassBadge } from '@/features/findings/components/priority-class-badge'
import { SEVERITY_BADGE_SOFT, type SeverityLevel } from '@/lib/severity-colors'
import { AlertTriangle, ArrowRight, FlaskConical, ListChecks } from 'lucide-react'
import type { PriorityClass } from '@/features/findings/types/finding.types'
import { useTranslation } from '@/context/i18n-provider'
import type { Condition } from '@/features/priority-rules/lib/conditions'

// A conservative subset of the main PriorityRule: the dialog is
// intentionally decoupled from the full rule entity so an in-progress
// form (unsaved changes) can also be previewed.
export interface DryRunRule {
  name: string
  priority_class: PriorityClass
  conditions: Condition[]
  /** An edit of this saved rule: the preview compares with the rule in force. */
  rule_id?: string
  evaluation_order?: number
}

interface DryRunSample {
  finding_id: string
  title: string
  severity: string
  current_class: PriorityClass
  would_be_class: PriorityClass
}

// Response of POST /api/v1/priority-rules/dry-run.
export interface DryRunResult {
  evaluated: number
  /** The tenant's open findings; above `cap` the counts are a sample. */
  open_findings: number
  matched: number
  /** Matches whose class would really change (an older server omits it: then `matched`). */
  changed?: number
  /** An edit: findings that leave the rule and whose class changes (in `changed`). */
  released?: number
  /** Matches a platform floor (KEV / validated ⇒ at least P1) keeps above the rule's class. */
  floored: number
  capped: boolean
  cap: number
  sample: DryRunSample[]
  would_be_distribution: Partial<Record<PriorityClass, number>>
}

const DRY_RUN_ENDPOINT = '/api/v1/priority-rules/dry-run'

/** Map a raw severity string to its centralized soft-tint badge classes. */
function severityBadgeClass(severity: string): string {
  const key = severity.toLowerCase() as SeverityLevel
  return SEVERITY_BADGE_SOFT[key] ?? SEVERITY_BADGE_SOFT.info
}

type FetchState =
  | { status: 'idle' }
  | { status: 'loading' }
  | { status: 'error'; message: string | null }
  | { status: 'done'; result: DryRunResult }

/**
 * The preview as the last step of creating or editing a rule: the person sees
 * what the rule changes, then saves it switched off or puts it in force.
 */
export interface DryRunDecision {
  saving: boolean
  /** `edit` changes a rule in force, `activate` switches a saved one on. */
  kind?: 'create' | 'activate' | 'edit'
  /** Not offered when the rule is in force: that would switch it off. */
  onSaveInactive?: () => void
  onCreateActive: () => void
}

interface DryRunDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  rule: DryRunRule | null
  /** Given when the preview is shown before a new rule is created. */
  decision?: DryRunDecision
}

export function DryRunDialog({ open, onOpenChange, rule, decision }: DryRunDialogProps) {
  const { t } = useTranslation()
  const [state, setState] = useState<FetchState>({ status: 'idle' })

  // Re-run whenever the dialog opens for a (possibly different) rule. Keyed on
  // the serialized predicate set so re-opening the same rule doesn't refetch,
  // and an edited in-progress rule does.
  const ruleKey = rule
    ? JSON.stringify({
        conditions: rule.conditions,
        priority_class: rule.priority_class,
        rule_id: rule.rule_id,
        evaluation_order: rule.evaluation_order,
      })
    : null

  useEffect(() => {
    if (!open || !ruleKey) {
      setState({ status: 'idle' })
      return
    }

    let cancelled = false
    setState({ status: 'loading' })

    // ruleKey is the serialized predicate set; parsing it here rather than
    // reading `rule` keeps the effect's dependencies exact — it re-runs only
    // when the dialog opens or the rule's predicates change, not on every
    // parent render that hands us a new `rule` object identity.
    const payload = JSON.parse(ruleKey) as Omit<DryRunRule, 'name'>

    post<DryRunResult>(DRY_RUN_ENDPOINT, payload)
      .then((result) => {
        if (cancelled) return
        setState({ status: 'done', result })
      })
      .catch((err: unknown) => {
        if (cancelled) return
        setState({ status: 'error', message: err instanceof Error ? err.message : null })
      })

    return () => {
      cancelled = true
    }
  }, [open, ruleKey])

  if (!rule) return null

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent size="lg">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <FlaskConical className="size-5" />
            {t('prioritization.dryRun.title', 'Test run: {name}', {
              name: rule.name || t('prioritization.dryRun.unsaved', '(unsaved rule)'),
            })}
          </DialogTitle>
          <DialogDescription>
            {decision?.kind === 'edit'
              ? t(
                  'prioritization.dryRun.beforeEdit',
                  'This is what your edit changes. Until you apply it, the saved rule stays in force.'
                )
              : decision
                ? t(
                    'prioritization.dryRun.beforeCreate',
                    'This is what the rule changes as soon as it is active. Nothing is saved yet.'
                  )
                : t(
                    'prioritization.dryRun.description',
                    'Preview the findings this rule would re-classify. No changes are applied.'
                  )}
          </DialogDescription>
        </DialogHeader>

        <DialogBody>
          <div className="space-y-4 py-2">
            {/* Target priority */}
            <div className="flex items-center gap-2 text-sm">
              <span className="text-muted-foreground">
                {t('prioritization.dryRun.target', 'Would reclassify matching findings to')}
              </span>
              <PriorityClassBadge priorityClass={rule.priority_class} />
            </div>

            {state.status === 'loading' ? (
              <LoadingState />
            ) : state.status === 'error' ? (
              // submit-error-ok: the result area of a preview, not a failed submit
              <Alert variant="destructive">
                <AlertTriangle className="size-4" />
                <AlertTitle>
                  {t('prioritization.dryRun.errorTitle', 'Could not evaluate the rule')}
                </AlertTitle>
                <AlertDescription>
                  {state.message ??
                    t(
                      'prioritization.dryRun.errorFallback',
                      'Failed to evaluate the rule. Try again.'
                    )}
                </AlertDescription>
              </Alert>
            ) : state.status === 'done' ? (
              <ResultView result={state.result} targetClass={rule.priority_class} />
            ) : null}
          </div>
        </DialogBody>

        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {decision
              ? t('prioritization.dryRun.back', 'Back to the rule')
              : t('prioritization.dryRun.close', 'Close')}
          </Button>
          {decision && (
            <>
              {decision.onSaveInactive && (
                <Button
                  variant="outline"
                  disabled={decision.saving}
                  onClick={decision.onSaveInactive}
                >
                  {t('prioritization.dryRun.saveInactive', 'Save as inactive')}
                </Button>
              )}
              <Button disabled={decision.saving} onClick={decision.onCreateActive}>
                {decision.kind === 'edit'
                  ? t('prioritization.dryRun.applyEdit', 'Apply changes')
                  : decision.kind === 'activate'
                    ? t('prioritization.dryRun.saveActive', 'Save and activate')
                    : t('prioritization.dryRun.createActive', 'Create and activate')}
              </Button>
            </>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function LoadingState() {
  const { t } = useTranslation()
  return (
    <div
      className="space-y-4"
      aria-busy="true"
      aria-label={t('prioritization.dryRun.evaluating', 'Evaluating rule')}
    >
      <div className="rounded-md border p-4">
        <Skeleton className="mb-3 h-4 w-40" />
        <Skeleton className="h-8 w-56" />
      </div>
      <div className="space-y-2">
        {[0, 1, 2].map((i) => (
          <Skeleton key={i} className="h-10 w-full" />
        ))}
      </div>
    </div>
  )
}

function ResultView({ result, targetClass }: { result: DryRunResult; targetClass: PriorityClass }) {
  const { t } = useTranslation()
  const { evaluated, open_findings, matched, floored, capped, cap, sample, would_be_distribution } =
    result
  // Only real changes count: a match already at the rule's class moves nothing.
  const released = result.released ?? 0
  const changed = (result.changed ?? matched) - released
  const unchanged = Math.max(matched - changed, 0)
  // Open findings that could not be evaluated (no asset, or a class set by hand).
  const notEvaluated = Math.max(open_findings - evaluated, 0)

  // Nothing to evaluate — no open findings were in scope at all.
  if (evaluated === 0) {
    return (
      <div className="rounded-md border border-dashed p-6 text-center">
        <ListChecks className="text-muted-foreground mx-auto mb-2 size-6" />
        <p className="text-sm font-medium">
          {t('prioritization.dryRun.none.title', 'No findings to evaluate')}
        </p>
        <p className="text-muted-foreground mt-1 text-xs">
          {t(
            'prioritization.dryRun.none.desc',
            'There are no findings in scope for this rule right now, so it would have no effect.'
          )}
        </p>
      </div>
    )
  }

  return (
    <>
      {/* Exact impact */}
      <div className="rounded-md border p-4">
        <div className="text-muted-foreground mb-2 flex items-center gap-2 text-sm font-medium">
          <ListChecks className="size-4" />
          {t('prioritization.dryRun.impact', 'Impact')}
        </div>
        <div className="flex items-baseline gap-2">
          <span className="text-figure tabular-nums">{changed}</span>
          <span className="text-muted-foreground text-sm">
            {t(
              'prioritization.dryRun.matchedOf',
              'of {evaluated} findings would be reclassified to',
              {
                evaluated,
              }
            )}{' '}
            <PriorityClassBadge priorityClass={targetClass} showTooltip={false} />
          </span>
        </div>
        {capped ? (
          <p
            className="mt-2 text-xs text-amber-600 dark:text-amber-400" /* palette-ok: caution note, no warning token */
          >
            {t(
              'prioritization.dryRun.sampled',
              'Sample: the {evaluated} most recent of {total} open findings were evaluated (limit {cap}). Counts for the whole organization may be higher.',
              { evaluated, total: open_findings, cap }
            )}
          </p>
        ) : (
          <p className="text-muted-foreground mt-2 text-xs">
            {notEvaluated > 0
              ? t(
                  'prioritization.dryRun.wholeTenantSkipped',
                  '{evaluated, plural, one {The # open finding that can be evaluated was checked} other {All # open findings that can be evaluated were checked}}. {skipped, plural, one {# more was not: it has} other {# more were not: they have}} no asset or a priority set by hand.',
                  { evaluated, skipped: notEvaluated }
                )
              : t(
                  'prioritization.dryRun.wholeTenant',
                  'All {total} open findings of the organization were evaluated.',
                  { total: evaluated }
                )}
          </p>
        )}
        {unchanged > 0 ? (
          <p className="text-muted-foreground mt-1 text-xs" data-testid="dry-run-unchanged">
            {t(
              'prioritization.dryRun.unchanged',
              '{count, plural, one {# more matching finding already has this priority and does not change.} other {# more matching findings already have this priority and do not change.}}',
              { count: unchanged }
            )}
          </p>
        ) : null}
        {released > 0 ? (
          <p className="mt-1 text-xs" data-testid="dry-run-released">
            {t(
              'prioritization.dryRun.released',
              '{count, plural, one {# finding leaves the rule and gets} other {# findings leave the rule and get}} another priority.',
              { count: released }
            )}
          </p>
        ) : null}
        {floored > 0 ? (
          <p className="text-muted-foreground mt-1 text-xs">
            {t(
              'prioritization.dryRun.floored',
              '{count} matching findings stay at P1 or above: known exploited (KEV) or validated findings cannot go below P1.',
              { count: floored }
            )}
          </p>
        ) : null}
      </div>

      {/* Would-be distribution */}
      {matched + released > 0 ? (
        <div className="rounded-md border p-4">
          <div className="text-muted-foreground mb-3 text-sm font-medium">
            {t('prioritization.dryRun.distribution', 'Would-be priority distribution')}
          </div>
          <div className="flex flex-wrap gap-3">
            {PRIORITY_ORDER.map((pc) => (
              <div key={pc} className="flex items-center gap-1.5">
                <PriorityClassBadge priorityClass={pc} showTooltip={false} />
                <span className="text-sm font-semibold tabular-nums">
                  {would_be_distribution[pc] ?? 0}
                </span>
              </div>
            ))}
          </div>
        </div>
      ) : null}

      {/* Sample findings */}
      <div className="space-y-2">
        <div className="flex items-center justify-between text-sm font-medium">
          <span>{t('prioritization.dryRun.samples', 'Sample findings')}</span>
          {sample.length < changed + released ? (
            <span className="text-muted-foreground text-xs font-normal">
              {t(
                'prioritization.dryRun.sampleShowingChanges',
                'Showing {shown} of {count, plural, one {# change} other {# changes}}',
                {
                  shown: sample.length,
                  count: changed + released,
                }
              )}
            </span>
          ) : null}
        </div>
        {sample.length > 0 ? (
          <ul className="max-h-64 space-y-1 overflow-y-auto rounded-md border p-2">
            {sample.map((f) => (
              <li
                key={f.finding_id}
                className="hover:bg-muted flex items-center justify-between rounded px-2 py-1.5 text-sm"
              >
                <span className="truncate pe-2">{f.title}</span>
                <div className="flex shrink-0 items-center gap-1.5">
                  <Badge
                    variant="outline"
                    className={cn('text-[10px] uppercase', severityBadgeClass(f.severity))}
                  >
                    {f.severity}
                  </Badge>
                  <PriorityClassBadge priorityClass={f.current_class} showTooltip={false} />
                  <ArrowRight
                    className="text-muted-foreground size-3"
                    aria-label={t('prioritization.dryRun.becomes', 'becomes')}
                  />
                  <PriorityClassBadge priorityClass={f.would_be_class} showTooltip={false} />
                </div>
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-muted-foreground rounded-md border border-dashed p-4 text-center text-sm">
            {matched > 0
              ? t(
                  'prioritization.dryRun.noChange',
                  'Every matching finding already has this priority, so nothing would change.'
                )
              : t(
                  'prioritization.dryRun.noMatch',
                  'No findings match this rule, so nothing would be reclassified.'
                )}
          </p>
        )}
      </div>

      <p className="text-muted-foreground border-t pt-3 text-xs">
        {t(
          'prioritization.dryRun.previewNote',
          'A preview only. Saving the rule reclassifies the matching findings.'
        )}
      </p>
    </>
  )
}
