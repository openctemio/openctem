'use client'

/**
 * Review: everything the scan will do, on one page, before it is created.
 * Every verdict here is the server's (scope check, workflow preview, zone
 * routing, schedule preview); Start stays disabled while one says no.
 */

import { AlertTriangle, CheckCircle2, Pencil, RefreshCw, ShieldAlert, XCircle } from 'lucide-react'
import { useTranslation } from '@/context/i18n-provider'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { FormField, FormStack } from '@/features/shared/components/forms'
import { cn } from '@/lib/utils'
import type { ApiScopeCheckRouting } from '@/features/scope'
import { ScanRoutingSection } from '@/features/scan-zones'
import type { ScanZone, ScanZonePreviewRequest } from '@/lib/api/scan-zone-types'
import type { NewScanFormData } from '../../types'
import { enTranslate, type Translate } from '../../lib/translate'
import { SENSOR_PREFERENCE_CONFIG } from '../../types'
import { onceRunAt, takesRuleSources } from '../../lib/scan-form'
import { schedulePreviewRequestFromForm } from '../../lib/schedule-preview'
import { viewerTimeZone } from '../../lib/zoned-time'
import { parsePastedTargets } from '../../lib/target-format'
import { SchedulePreview } from '../schedule-preview'
import type { ScanReview } from '../../hooks/use-scan-review'
import type { ScanWizardStep } from './scan-stepper'
import { WorkflowPreviewBody } from './workflow-preview'
import { ReadinessLine, RefusalGroups } from './refusal-groups'
import { ZoneSensorsReadiness } from '@/features/sensors/components/sensor-readiness'
import { formatNumber } from '@/lib/app-locale'
import { SelectionLine } from '@/features/assets/components/selection'

interface ReviewStepProps {
  data: NewScanFormData
  onChange: (data: Partial<NewScanFormData>) => void
  review: ScanReview
  onEdit: (step: ScanWizardStep) => void
  /** What the scan runs, for display (scanner or workflow name). */
  whatLabel: string
  zones: ScanZone[]
  canReadZones: boolean
  zoneRequest: ScanZonePreviewRequest
  /**
   * Why a start would be refused (no online sensor has the scanner), else
   * null: the Runs on row says so instead of "waits", and the scan is saved
   * without running.
   */
  runRefusal?: string | null
  /** Scan approval (RFC-073): what the organization's rules ask, if anything. */
  approvalBlock?: React.ReactNode
}

function Row({
  title,
  step,
  onEdit,
  children,
}: {
  title: string
  step?: ScanWizardStep
  onEdit: (step: ScanWizardStep) => void
  children: React.ReactNode
}) {
  const { t } = useTranslation()
  return (
    <div className="grid gap-1 border-b py-3 last:border-b-0 sm:grid-cols-[7rem_1fr_auto] sm:gap-3">
      <dt className="text-dense text-muted-foreground">{title}</dt>
      <dd className="min-w-0 text-dense">{children}</dd>
      {step && (
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className="justify-self-start sm:justify-self-end"
          onClick={() => onEdit(step)}
          aria-label={t('scans.review.editRow', undefined, { title: title.toLowerCase() })}
        >
          <Pencil aria-hidden />
          {t('scans.review.edit')}
        </Button>
      )}
    </div>
  )
}

export function scheduleSummary(data: NewScanFormData, t: Translate = enTranslate): string {
  const s = data.schedule
  if (s.runImmediately) return t('scans.review.sumNow')
  if (s.saveOnly) return t('scans.review.sumSave')
  const zone = s.timezone || viewerTimeZone()
  switch (s.frequency) {
    case 'once': {
      const at = onceRunAt(data)
      return at
        ? t('scans.review.sumOnce', undefined, {
            date: s.runAtDate ?? '',
            time: s.runAtTime ?? '',
            zone,
          })
        : t('scans.review.sumOnceIncomplete')
    }
    case 'daily':
      return t('scans.review.sumDaily', undefined, { time: s.time ?? '00:00', zone })
    case 'weekly':
      return t('scans.review.sumWeekly', undefined, {
        day: t(`scans.day.${s.dayOfWeek ?? 1}`),
        time: s.time ?? '00:00',
        zone,
      })
    case 'monthly':
      return t('scans.review.sumMonthly', undefined, {
        day: s.dayOfMonth ?? 1,
        time: s.time ?? '00:00',
        zone,
      })
    default:
      return t('scans.review.sumDemand')
  }
}

/** Where the scan would run and why, from the scope check. */
export function RoutingNote({ routing }: { routing?: ApiScopeCheckRouting }) {
  const { t } = useTranslation()
  if (!routing?.runs_on) return null
  const name = routing.sensor?.name ?? ''
  let text: string
  switch (routing.reason) {
    case 'platform_needs_proof':
      text = t(
        'scans.routing.ownBecauseProof',
        'runs on your sensor {name}, because shared sensors need a verified domain',
        { name }
      )
      break
    case 'tenant_first':
      text = name
        ? t('scans.routing.own', 'runs on your sensor {name}', { name })
        : t('scans.routing.ownAny', 'runs on your own sensors')
      break
    case 'tenant_busy':
      text = t('scans.routing.busy', 'waits for one of your sensors (all are busy)')
      break
    case 'platform_sensors':
      text = t('scans.routing.platform', 'runs on shared sensors')
      break
    case 'internal_targets':
      text = t(
        'scans.routing.internal',
        'waits for one of your sensors: private targets never go to shared sensors'
      )
      break
    default:
      text = t('scans.routing.waits', 'waits: none of your sensors that run this scan is online')
  }
  const waits = routing.runs_on === 'waits'
  return (
    <span
      className={cn('block text-xs', waits ? 'text-warning' : 'text-muted-foreground')}
      data-testid="routing-note"
    >
      → {text}
    </span>
  )
}

export function ReviewStep({
  data,
  onChange,
  review,
  onEdit,
  whatLabel,
  zones,
  canReadZones,
  zoneRequest,
  runRefusal,
  approvalBlock,
}: ReviewStepProps) {
  const { t } = useTranslation()
  const tgt = data.targets
  // Typed targets (not picked assets or inventory names) the review may take out.
  const typedSet = new Set(tgt.customTargets.map((x) => x.trim().toLowerCase()))
  const typed = parsePastedTargets(tgt.customTargets).targets.length
  const expanded = tgt.coverage && tgt.coverage !== 'host' ? (tgt.expandedTargets ?? []).length : 0
  const results = review.scope.results ?? []
  const allowed = results.filter((r) => r.allowed).length
  const refused = review.refused
  // The rule is the only target: its assets are known when the scan runs.
  const ruleOnly = !!tgt.selection && review.targets.length === 0 && tgt.assetGroupIds.length === 0

  const removeTargets = (list: string[]) => {
    const bad = new Set(list.map((r) => r.toLowerCase()))
    const keepIds = tgt.assetIds.filter((id) => !bad.has((tgt.assetNames[id] ?? '').toLowerCase()))
    const names = Object.fromEntries(keepIds.map((id) => [id, tgt.assetNames[id]]))
    onChange({
      targets: {
        ...tgt,
        assetIds: keepIds,
        assetNames: names,
        customTargets: [
          ...parsePastedTargets(tgt.customTargets).targets.filter((x) => !bad.has(x.toLowerCase())),
          ...parsePastedTargets(tgt.customTargets).invalid.map((i) => i.input),
        ],
        expandedTargets: (tgt.expandedTargets ?? []).filter((e) => !bad.has(e.toLowerCase())),
      },
    })
  }

  const parts = [
    tgt.assetIds.length > 0 &&
      t(
        tgt.assetIds.length === 1 ? 'scans.review.partAssetOne' : 'scans.review.partAssetMany',
        undefined,
        { count: tgt.assetIds.length }
      ),
    typed > 0 && t('scans.review.partTyped', undefined, { count: typed }),
    expanded > 0 && t('scans.review.partCoverage', undefined, { count: expanded }),
    tgt.assetGroupIds.length > 0 &&
      t(
        tgt.assetGroupIds.length === 1 ? 'scans.review.partGroupOne' : 'scans.review.partGroupMany',
        undefined,
        { count: tgt.assetGroupIds.length }
      ),
    !!tgt.selection && review.targets.length > 0 && t('scans.review.partRule'),
  ].filter(Boolean)

  return (
    <FormStack className="px-4 py-4 sm:px-6">
      <FormField id="review-name" label={t('scans.review.scanName')}>
        <Input
          value={data.name}
          onChange={(e) => onChange({ name: e.target.value })}
          placeholder={t('scans.review.namePlaceholder')}
        />
      </FormField>

      <dl className="rounded-lg border px-3">
        <Row title={t('scans.review.rowWhat')} step="basic" onEdit={onEdit}>
          <span className="font-medium">{whatLabel}</span>{' '}
          <span className="text-muted-foreground">
            (
            {data.mode === 'workflow'
              ? t('scans.review.workflowKind')
              : t('scans.review.singleKind')}
            )
          </span>
        </Row>
        <Row title={t('scans.review.rowTargets')} step="targets" onEdit={onEdit}>
          <span className="font-medium">
            {review.targets.length === 0 && tgt.selection
              ? t('scans.selection.label')
              : t(
                  review.targets.length === 1
                    ? 'scans.summary.targetsOne'
                    : 'scans.summary.targetsMany',
                  undefined,
                  { count: formatNumber(review.targets.length) }
                )}
          </span>
          {parts.length > 0 && <span className="text-muted-foreground">, {parts.join(', ')}</span>}
          {tgt.selection && (
            <SelectionLine selection={tgt.selection} className="mt-1" data-testid="review-rule" />
          )}
          {review.scope.available && review.targets.length > 0 && (
            <span className="mt-1 flex items-center gap-1 text-xs">
              {review.scope.isLoading && results.length === 0 ? (
                <span className="text-muted-foreground">{t('scans.scope.checking')}</span>
              ) : refused.length > 0 ? (
                <>
                  <ShieldAlert className="h-3.5 w-3.5 text-warning" aria-hidden />
                  {t('scans.summary.inScope', undefined, { count: allowed })},{' '}
                  <span className="text-warning">
                    {t('scans.summary.mayNotScan', undefined, { count: refused.length })}
                  </span>
                </>
              ) : results.length > 0 && review.neverCount === 0 ? (
                <>
                  <CheckCircle2 className="h-3.5 w-3.5 text-success" aria-hidden />{' '}
                  {t('scans.summary.allInScope')}
                </>
              ) : null}
            </span>
          )}
          {review.neverCount > 0 && (
            <span className="mt-1 flex items-center gap-1 text-xs text-warning">
              <AlertTriangle className="h-3.5 w-3.5" aria-hidden />
              {t('scans.review.neverOpens', undefined, { count: review.neverCount })}
            </span>
          )}
        </Row>
        <Row title={t('scans.review.rowRunsOn')} step="basic" onEdit={onEdit}>
          {t(
            `scans.sensorPref.${data.sensorPreference in SENSOR_PREFERENCE_CONFIG ? data.sensorPreference : 'auto'}.label`
          )}
          {runRefusal ? (
            <span className="block text-xs text-warning" data-testid="run-refusal">
              {t('scans.review.runRefused', undefined, { reason: runRefusal })}
            </span>
          ) : (
            <RoutingNote routing={review.scope.routing} />
          )}
          {data.scanZoneId && (
            <span className="text-muted-foreground">
              ,{' '}
              {t('scans.review.zone', undefined, {
                name: zones.find((z) => z.id === data.scanZoneId)?.name ?? data.scanZoneId,
              })}
            </span>
          )}
          {data.scanZoneId && (
            <ZoneSensorsReadiness
              sensorIds={zones.find((z) => z.id === data.scanZoneId)?.sensor_ids ?? []}
            />
          )}
        </Row>
        {takesRuleSources(data) && (
          <Row title={t('scans.review.rowRules')} step="options" onEdit={onEdit}>
            {t(`scans.rules.review.${data.ruleSources || 'inherit'}`)}
            {data.ruleSources !== 'platform' && data.customTemplateIds.length > 0 && (
              <span className="text-muted-foreground">
                ,{' '}
                {t('scans.rules.review.templates', undefined, {
                  count: data.customTemplateIds.length,
                })}
              </span>
            )}
          </Row>
        )}
        <Row title={t('scans.review.rowWhen')} step="schedule" onEdit={onEdit}>
          {scheduleSummary(data, t)}
          {!data.schedule.runImmediately && !data.schedule.saveOnly && (
            <div className="mt-2">
              <SchedulePreview request={schedulePreviewRequestFromForm(data, 3)} />
            </div>
          )}
        </Row>
      </dl>

      {refused.length > 0 && (
        <section aria-label={t('scans.review.refusedLabel')} className="min-w-0 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <ReadinessLine total={results.length} ready={allowed} blocked={refused.length} />
            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => void review.scope.recheck()}
                disabled={review.scope.isLoading}
              >
                <RefreshCw
                  className={cn('me-1 h-3.5 w-3.5', review.scope.isLoading && 'animate-spin')}
                  aria-hidden
                />
                {t('scans.review.recheck', 'Re-check')}
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => removeTargets(refused)}
              >
                {refused.length === 1 ? t('scans.review.removeIt') : t('scans.review.removeThem')}
              </Button>
            </div>
          </div>
          <RefusalGroups
            results={results}
            probeTier={review.scope.tier}
            sensorPreference={data.sensorPreference}
            onRemove={removeTargets}
            onUseOwnSensors={() => onChange({ sensorPreference: 'tenant' })}
            onRecheck={() => void review.scope.recheck()}
          />
        </section>
      )}

      {data.mode === 'workflow' && review.workflow.data && (
        <section aria-label={t('scans.review.workflow')} className="rounded-lg border p-3">
          <h3 className="mb-2 text-sm font-semibold">{t('scans.review.workflow')}</h3>
          <WorkflowPreviewBody preview={review.workflow.data} />
        </section>
      )}

      {canReadZones && (!ruleOnly || zones.length > 0) && (
        <div className="rounded-lg border">
          <ScanRoutingSection
            zones={zones}
            value={data.scanZoneId}
            onChange={(scanZoneId) => onChange({ scanZoneId })}
            request={zoneRequest}
            foundAtRun={ruleOnly}
            removable={(target) => typedSet.has(target.toLowerCase())}
            refusalsListed={refused.length > 0}
            onRemove={(targets) => {
              const drop = new Set(targets.map((x) => x.toLowerCase()))
              onChange({
                targets: {
                  ...data.targets,
                  customTargets: data.targets.customTargets.filter(
                    (x) => !drop.has(x.trim().toLowerCase())
                  ),
                },
              })
            }}
          />
        </div>
      )}

      {(review.blockers.length > 0 || review.warnings.length > 0) && (
        <ul className="space-y-1.5" aria-label={t('scans.review.beforeStart')}>
          {review.blockers.map((b) => (
            <li key={b} className="flex items-start gap-2 text-sm text-destructive">
              <XCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
              {b}
            </li>
          ))}
          {review.warnings.map((w) => (
            <li key={w} className="flex items-start gap-2 text-sm text-muted-foreground">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warning" aria-hidden />
              {w}
            </li>
          ))}
        </ul>
      )}
      {approvalBlock}
    </FormStack>
  )
}
