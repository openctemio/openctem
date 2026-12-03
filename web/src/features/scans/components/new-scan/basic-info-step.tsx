/**
 * Basic Info Step
 *
 * Step 1: name, the scan intensity (RFC-071: passive, active, intrusive;
 * every choice below is filtered by it), then what to run: a single check
 * (one scanner) or a scan workflow. The starter workflows (system templates tagged "starter":
 * Discover, Discover + Vuln, Web app, Network, Code / CI) are offered first;
 * any other active workflow is one choice away. Every list comes from the
 * API: the tool registry's active scanners and the active workflow templates.
 */

'use client'

import { capabilityLabel } from '@/lib/capability-label'
import { Input } from '@/components/ui/input'
import { useTranslation } from '@/context/i18n-provider'
import { Label } from '@/components/ui/label'
import { FormField, FormStack } from '@/features/shared/components/forms'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { Badge } from '@/components/ui/badge'
import Link from '@/components/link'
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectLabel,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { cn } from '@/lib/utils'
import { safeHref } from '@/lib/safe-href'
import {
  byReadiness,
  firstProblem,
  canScan,
  isRunnable,
  skippedSteps,
  readinessFixHref,
  problemText,
  readinessLabel,
  stepFix,
  stepReason,
  type WorkflowReadiness,
} from '@/features/scan-workflows/lib/readiness'
import { Layers, ChevronRight } from 'lucide-react'
import { useMemo } from 'react'
import type { NewScanFormData } from '../../types'
import { useScanWorkflows } from '@/lib/api/scan-workflow-hooks'
import { WorkflowStagesView } from '@/features/scan-workflows/components/workflow-stages'
import { planStages } from '@/features/scan-workflows/lib/workflow-stages'
import { ScannerSelect } from '../scanner-select'
import { TENABLE_CONNECTOR_ENABLED } from '@/features/integrations/config/feature-gates'
import { TENABLE_SC_TOOL } from '@/features/integrations/lib/tenable-sc'
import { TenableScanFields } from './tenable-scan-fields'
import { useModuleEnabled } from '@/features/integrations/api/use-tenant-modules'
import { Module } from '@/config/route-permissions'
import type { ScanIntensity } from '@/lib/api/scan-types'
import { IntensityPicker } from '../intensity-picker'
import {
  fitsIntensity,
  intensityForTier,
  toolTier,
  workflowTier,
  type ProbeTier,
} from '../../lib/scan-intensity'
import { continuousDiscoveryPair } from '../../lib/continuous-discovery'

interface BasicInfoStepProps {
  data: NewScanFormData
  onChange: (data: Partial<NewScanFormData>) => void
  /**
   * Edit: the API cannot change a configuration between single and workflow
   * (scan_type is fixed), so the mode switch is not offered.
   */
  lockMode?: boolean
  /**
   * The step's problems are shown (the person left the step, or tried to
   * create): each missing value is marked at its field, so "Go to What"
   * lands on the field to fix.
   */
  showErrors?: boolean
}

export function BasicInfoStep({
  data,
  onChange,
  lockMode = false,
  showErrors = false,
}: BasicInfoStepProps) {
  const { t } = useTranslation()
  // Workflow scans are a module: when it is off for the organization the
  // API refuses them, so none is offered (an existing workflow scan being
  // edited keeps showing its workflow).
  const workflowsEnabled = useModuleEnabled(Module.ScanWorkflows)
  const offerWorkflows = workflowsEnabled || (lockMode && data.mode === 'workflow')
  // The workflows are needed to offer the starters, unless the mode is
  // locked to a single scan (Edit) or workflows are not offered.
  const { data: workflowsData, isLoading: isLoadingWorkflows } = useScanWorkflows(
    !offerWorkflows || (lockMode && data.mode === 'single')
      ? undefined
      : { is_active: true, per_page: 100, include: 'readiness' },
    { revalidateOnFocus: false, isPaused: () => !offerWorkflows }
  )
  // Workflows that can run here come first, then those that run in part
  // (their steps without a tool or sensor are skipped: a scan runs what is
  // supported); CI-only ones stay visible, off, with why (a hidden card
  // would hide what the product can do).
  const workflows = useMemo(() => byReadiness(workflowsData?.data ?? []), [workflowsData?.data])
  const runnable = useMemo(() => workflows.filter((w) => isRunnable(w.readiness)), [workflows])
  const partly = useMemo(
    () => workflows.filter((w) => !isRunnable(w.readiness) && canScan(w.readiness)),
    [workflows]
  )
  const notAvailable = useMemo(() => workflows.filter((w) => !canScan(w.readiness)), [workflows])
  const starters = useMemo(
    () => workflows.filter((p) => p.is_system_template && (p.tags ?? []).includes('starter')),
    [workflows]
  )
  const selectedWorkflow = workflows.find((w) => w.id === data.workflowId)
  const selectedStarter = starters.find((w) => w.id === data.workflowId)
  // The tier each workflow probes at, for the intensity filter.
  const tierOf = useMemo(() => {
    const m = new Map<string, ProbeTier>()
    for (const w of workflows) m.set(w.id, workflowTier(w.steps))
    return m
  }, [workflows])
  const aboveReason = (tier: ProbeTier | undefined): string | undefined =>
    tier !== undefined && !fitsIntensity(tier, data.intensity)
      ? t('scans.intensity.aboveCeiling', undefined, {
          level: t(`scans.intensity.${intensityForTier(tier)}`),
        })
      : undefined
  const pair = useMemo(() => continuousDiscoveryPair(starters), [starters])
  // What the "what to run" choice shows as selected
  const choice =
    data.mode === 'single'
      ? 'single'
      : data.continuousProbeWorkflowId && pair
        ? 'continuous'
        : selectedStarter
          ? selectedStarter.id
          : 'other'
  const choose = (value: string) => {
    if (value === 'single') {
      onChange({ mode: 'single', workflowId: undefined, continuousProbeWorkflowId: undefined })
    } else if (value === 'continuous' && pair) {
      // Passive discovery of the roots every day; the probing scan is saved
      // with it (active, only assets new since its last run).
      onChange({
        mode: 'workflow',
        scannerName: '',
        workflowId: pair.passive.id,
        continuousProbeWorkflowId: pair.probe.id,
        intensity: 'passive',
        schedule: { ...data.schedule, runImmediately: false, saveOnly: false, frequency: 'daily' },
      })
    } else if (value === 'other') {
      onChange({
        mode: 'workflow',
        scannerName: '',
        workflowId: selectedStarter ? undefined : data.workflowId,
        continuousProbeWorkflowId: undefined,
      })
    } else {
      // A discovery starter that sends nothing to the targets defaults the
      // scan to passive.
      const passive = tierOf.get(value) === 0
      onChange({
        mode: 'workflow',
        scannerName: '',
        workflowId: value,
        continuousProbeWorkflowId: undefined,
        ...(passive ? { intensity: 'passive' as ScanIntensity } : {}),
      })
    }
  }
  // A lower intensity drops a scanner or workflow above it.
  const changeIntensity = (intensity: ScanIntensity) => {
    const next: Partial<NewScanFormData> = { intensity }
    if (
      data.mode === 'single' &&
      data.scannerName &&
      !fitsIntensity(toolTier(data.scannerName), intensity)
    ) {
      next.scannerName = ''
    }
    const wfTier = data.workflowId ? tierOf.get(data.workflowId) : undefined
    if (data.mode === 'workflow' && wfTier !== undefined && !fitsIntensity(wfTier, intensity)) {
      next.workflowId = undefined
      next.continuousProbeWorkflowId = undefined
    }
    onChange(next)
  }
  const runnableHere = runnable.filter((w) => !aboveReason(tierOf.get(w.id)))
  const partlyHere = partly.filter((w) => !aboveReason(tierOf.get(w.id)))
  const aboveHere = [...runnable, ...partly].filter((w) => !!aboveReason(tierOf.get(w.id)))

  return (
    <FormStack className="px-4 py-4 sm:px-6">
      {/* Scan Name */}
      <FormField
        id="scan-name"
        label={t('scans.basic.name')}
        error={showErrors && !data.name.trim() ? t('scans.err.name') : undefined}
      >
        <Input
          placeholder={t('scans.basic.namePlaceholder')}
          value={data.name}
          onChange={(e) => onChange({ name: e.target.value })}
        />
      </FormField>

      {/* Intensity first: everything below is filtered by it */}
      <IntensityPicker value={data.intensity} onChange={changeIntensity} />

      {/* What to run: a single check, a starter workflow or another workflow */}
      {!lockMode && offerWorkflows && (
        <FormField group label={t('scans.basic.whatToRun')}>
          <RadioGroup
            value={choice}
            onValueChange={choose}
            className="grid grid-cols-1 gap-2 sm:grid-cols-2"
          >
            <ChoiceCard
              value="single"
              title={t('scans.basic.singleCheck')}
              description={t('scans.basic.singleCheckHint')}
            />
            {starters.map((s) => (
              <ChoiceCard
                key={s.id}
                value={s.id}
                title={s.name}
                description={s.description ?? ''}
                stages={planStages(s.steps ?? []).stages.map((g) => g.map((st) => st.name))}
                readiness={s.readiness}
                aboveCeiling={aboveReason(tierOf.get(s.id))}
              />
            ))}
            {pair && (
              <ChoiceCard
                value="continuous"
                title={t('scans.basic.continuous')}
                description={t('scans.basic.continuousHint')}
                readiness={pair.passive.readiness}
              />
            )}
            <ChoiceCard
              value="other"
              title={t('scans.basic.anotherWorkflow')}
              description={t('scans.basic.anotherWorkflowHint')}
            />
          </RadioGroup>
        </FormField>
      )}

      {/* Single scan: the scanner, from the tool registry */}
      {data.mode === 'single' && (
        <FormField
          id="scan-scanner"
          label={t('scans.basic.scanner')}
          error={showErrors && !data.scannerName ? t('scans.err.scanner') : undefined}
          hint={
            <>
              {t('scans.basic.scannerHint')}
              {!lockMode && ` ${t('scans.basic.chainHint')}`}
            </>
          }
        >
          {(control) => (
            <ScannerSelect
              {...control}
              value={data.scannerName}
              onChange={(scannerName) => onChange({ scannerName })}
              allowConnectors={TENABLE_CONNECTOR_ENABLED}
              zoneId={data.scanZoneId}
              intensity={data.intensity}
            />
          )}
        </FormField>
      )}

      {/* A Tenable.sc scan: the connector, policy and repository it launches with */}
      {data.mode === 'single' && data.scannerName === TENABLE_SC_TOOL && (
        <TenableScanFields
          value={data.scannerConfig}
          onChange={(scannerConfig) => onChange({ scannerConfig })}
        />
      )}

      {/* Workflow Scan: Workflow Selection (a starter is chosen above) */}
      {data.mode === 'workflow' && (lockMode || !selectedStarter) && (
        <FormStack className="gap-3">
          <FormField
            label={t('scans.basic.selectWorkflow')}
            error={showErrors && !data.workflowId ? t('scans.err.workflow') : undefined}
            hint={
              !isLoadingWorkflows && workflows.length === 0 ? (
                <Link href="/scans/workflows" className="underline">
                  {t('scans.basic.createWorkflow')}
                </Link>
              ) : undefined
            }
          >
            {(control) => (
              <Select
                value={data.workflowId || undefined}
                onValueChange={(value) => onChange({ workflowId: value })}
              >
                <SelectTrigger
                  {...control}
                  className="w-full"
                  aria-label={t('scans.basic.workflow')}
                >
                  <SelectValue
                    placeholder={
                      isLoadingWorkflows
                        ? t('scans.basic.loadingWorkflows')
                        : workflows.length === 0
                          ? t('scans.basic.noActiveWorkflows')
                          : t('scans.basic.chooseWorkflow')
                    }
                  />
                </SelectTrigger>
                <SelectContent>
                  {data.workflowId && !selectedWorkflow && !isLoadingWorkflows && (
                    <SelectItem value={data.workflowId}>
                      {t('scans.basic.currentInactive')}
                    </SelectItem>
                  )}
                  {runnableHere.map((workflow) => (
                    <SelectItem key={workflow.id} value={workflow.id}>
                      <div className="flex items-center gap-2">
                        <span>{workflow.name}</span>
                        {workflow.is_system_template && (
                          <Badge variant="outline" className="text-xs">
                            {t('scans.basic.system')}
                          </Badge>
                        )}
                        {readinessLabel(workflow.readiness, t) && (
                          <span className="text-cap text-warning">
                            {readinessLabel(workflow.readiness, t)}
                          </span>
                        )}
                      </div>
                    </SelectItem>
                  ))}
                  {partlyHere.length > 0 && (
                    <SelectGroup>
                      <SelectLabel className="text-xs text-muted-foreground">
                        {t('scans.basic.runsInPart')}
                      </SelectLabel>
                      {partlyHere.map((workflow) => (
                        <SelectItem key={workflow.id} value={workflow.id}>
                          <div className="flex items-center gap-2">
                            <span>{workflow.name}</span>
                            <span className="text-cap text-warning">
                              {problemText(workflow.readiness, t) ??
                                readinessLabel(workflow.readiness, t)}
                            </span>
                          </div>
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  )}
                  {aboveHere.length > 0 && (
                    <SelectGroup>
                      <SelectLabel className="text-xs text-muted-foreground">
                        {t('scans.intensity.aboveGroup')}
                      </SelectLabel>
                      {aboveHere.map((workflow) => (
                        <SelectItem
                          key={workflow.id}
                          value={workflow.id}
                          disabled
                          title={aboveReason(tierOf.get(workflow.id))}
                        >
                          <div className="flex items-center gap-2">
                            <span>{workflow.name}</span>
                            <span className="text-cap text-muted-foreground">
                              {aboveReason(tierOf.get(workflow.id))}
                            </span>
                          </div>
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  )}
                  {notAvailable.length > 0 && (
                    <SelectGroup>
                      <SelectLabel className="text-xs text-muted-foreground">
                        {t('scans.basic.notAvailable')}
                      </SelectLabel>
                      {notAvailable.map((workflow) => (
                        <SelectItem
                          key={workflow.id}
                          value={workflow.id}
                          disabled
                          title={problemText(workflow.readiness, t)}
                        >
                          <div className="flex items-center gap-2">
                            <span>{workflow.name}</span>
                            <span className="text-cap text-muted-foreground">
                              {problemText(workflow.readiness, t) ??
                                readinessLabel(workflow.readiness, t)}
                            </span>
                          </div>
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  )}
                </SelectContent>
              </Select>
            )}
          </FormField>

          {/* Selected workflow: its steps, in order */}
          {selectedWorkflow && (
            <div className="rounded-lg border bg-card p-4 space-y-3">
              <div className="min-w-0">
                <h4 className="font-medium truncate">{selectedWorkflow.name}</h4>
                {selectedWorkflow.description && (
                  <p className="text-sm text-muted-foreground line-clamp-2">
                    {selectedWorkflow.description}
                  </p>
                )}
              </div>
              <div className="space-y-2">
                <div className="flex items-center gap-2 text-sm font-medium">
                  <Layers className="h-4 w-4 shrink-0" />
                  <span>
                    {t('scans.basic.steps', undefined, {
                      count: selectedWorkflow.steps?.length ?? 0,
                    })}
                  </span>
                </div>
                <WorkflowStagesView
                  steps={selectedWorkflow.steps ?? []}
                  maxParallel={selectedWorkflow.settings?.max_parallel_steps || 3}
                />
              </div>
            </div>
          )}
        </FormStack>
      )}
    </FormStack>
  )
}

/** One "what to run" option: a radio with a title, a description and steps. */
function ChoiceCard({
  value,
  title,
  description,
  stages,
  readiness,
  aboveCeiling,
}: {
  value: string
  title: string
  description: string
  /** Step names by stage: steps of one stage run in parallel. */
  stages?: string[][]
  readiness?: WorkflowReadiness
  /** Why the choice is above the scan's intensity, when it is. */
  aboveCeiling?: string
}) {
  const { t } = useTranslation()
  const id = `run-choice-${value}`
  // Off only above the intensity or for a CI-only workflow; a blocked one
  // runs in part and says which steps are skipped.
  const off = !canScan(readiness) || !!aboveCeiling
  const inPart = !off && !isRunnable(readiness)
  const label = aboveCeiling ?? readinessLabel(readiness, t)
  const problem = aboveCeiling ? undefined : firstProblem(readiness)
  const fixHref = readinessFixHref(readiness)
  const problemReason = problem ? stepReason(problem, t) : undefined
  const problemFix = problem ? stepFix(problem, t) : undefined
  // Optional steps no tool runs yet: said up front, so a run without them
  // does not look broken later.
  const skipped = off ? [] : skippedSteps(readiness)
  return (
    <Label
      htmlFor={id}
      className={cn(
        'flex items-start gap-2.5 rounded-lg border border-input p-3 font-normal has-[[data-state=checked]]:border-foreground has-[[data-state=checked]]:bg-foreground/5',
        off ? 'cursor-not-allowed opacity-60' : 'cursor-pointer hover:bg-muted/50'
      )}
    >
      <RadioGroupItem
        value={value}
        id={id}
        className="mt-0.5"
        aria-label={title}
        disabled={off}
        aria-describedby={label ? `${id}-readiness` : undefined}
      />
      <span className="min-w-0 space-y-1">
        <span className="block text-body font-medium">{title}</span>
        <span className="line-clamp-2 text-dense text-muted-foreground">{description}</span>
        {label && (
          <span
            id={`${id}-readiness`}
            className={cn('block text-cap', off ? 'text-muted-foreground' : 'text-warning')}
          >
            {problemReason ?? label}
            {problemFix && fixHref && (
              <>
                {' '}
                <Link href={safeHref(fixHref) ?? '#'} className="underline">
                  {problemFix}
                </Link>
              </>
            )}
          </span>
        )}
        {inPart && (
          <span className="block text-cap text-muted-foreground" data-testid="runs-in-part">
            {t('scans.readiness.runsInPart')}
          </span>
        )}
        {skipped.length > 0 && (
          <span className="block text-cap text-muted-foreground" data-testid="skipped-note">
            {t('scans.readiness.skippedSome', undefined, {
              count: skipped.length,
              capabilities: skipped
                .map((x) => (x.capability ? capabilityLabel(x.capability, t) : x.name))
                .join(', '),
            })}
          </span>
        )}
        {stages && stages.length > 0 && (
          <span
            className="flex flex-wrap items-center gap-0.5 text-cap text-muted-foreground"
            aria-label={t('scans.basic.stages')}
          >
            {stages.map((names, i) => (
              <span key={i} className="flex items-center">
                {i > 0 && <ChevronRight className="h-3 w-3" />}
                {names.length > 1
                  ? t('scans.basic.inParallel', undefined, { names: names.join(' + ') })
                  : names[0]}
              </span>
            ))}
          </span>
        )}
      </span>
    </Label>
  )
}
