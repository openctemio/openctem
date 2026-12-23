'use client'

/**
 * Everything the Review step shows and the reasons Start is disabled, from
 * the server's answers only: the scope check of the direct targets (the same
 * request the selection summary made, so it is cached), the workflow preview
 * (readiness, skipped and blocking steps, targets waiting for their scan windows) and the form's own
 * completeness. The create request is re-validated by the API anyway.
 */

import { scopeCheckTier } from '../lib/scan-intensity'
import { useMemo } from 'react'
import { useTranslation } from '@/context/i18n-provider'
import { useScopeCheck } from '@/features/scope'
import { useDebounce } from '@/hooks/use-debounce'
import type { NewScanFormData } from '../types'
import {
  basicInfoError,
  directTargets,
  optionsError,
  scheduleError,
  targetsError,
} from '../lib/scan-form'
import {
  useWorkflowPreview,
  type WorkflowPreviewRequest,
} from '../components/new-scan/workflow-preview'
import { SUMMARY_SCOPE_DEBOUNCE_MS } from '../components/target-picker/selection-summary'

export interface ScanReview {
  /** Why the scan cannot be created as it is; empty when it can. */
  blockers: string[]
  /**
   * The blockers other than refused targets: empty when the scan can start
   * for its allowed targets with the refused ones skipped.
   */
  otherBlockers: string[]
  /** Direct targets the scope check allows. */
  allowedCount: number
  /** What the user should know before starting. */
  warnings: string[]
  /** Direct targets the scope check refused (by name). */
  refused: string[]
  /**
   * Targets whose scan windows never open: the scan can still be saved, but
   * a run cannot start (the trigger refuses it), so the wizard saves it
   * without running and says so.
   */
  neverCount: number
  scope: ReturnType<typeof useScopeCheck>
  workflow: ReturnType<typeof useWorkflowPreview>
  targets: string[]
}

export function useScanReview(
  form: NewScanFormData,
  workflowRequest: WorkflowPreviewRequest,
  enabled: boolean,
  /** Targets with never-opening windows, from the zone preview (any scan). */
  zoneNeverCount = 0
): ScanReview {
  const { t } = useTranslation()
  const targets = directTargets(form)
  const joined = useDebounce(targets.join('\n'), SUMMARY_SCOPE_DEBOUNCE_MS)
  const list = enabled && joined ? joined.split('\n') : []
  const scope = useScopeCheck(list, {
    sensor_preference:
      form.sensorPreference === 'tenant' || form.sensorPreference === 'platform'
        ? form.sensorPreference
        : 'auto',
    scanner_name: form.mode === 'single' ? form.scannerName || undefined : undefined,
    tier: scopeCheckTier(form),
    // The picked zone settles a target several sites' zones hold.
    scan_zone_id: form.scanZoneId || undefined,
  })
  const workflow = useWorkflowPreview(workflowRequest, enabled && form.mode === 'workflow')

  return useMemo(() => {
    const blockers: string[] = []
    const otherBlockers: string[] = []
    const warnings: string[] = []
    for (const problem of [
      basicInfoError(form, t),
      targetsError(form, t),
      optionsError(form, t),
      scheduleError(form, { requireFuture: true }, t),
    ]) {
      if (problem) {
        blockers.push(problem)
        otherBlockers.push(problem)
      }
    }
    const refused = (scope.results ?? []).filter((r) => !r.allowed).map((r) => r.target ?? '')
    if (refused.length > 0) {
      // Create refuses the whole request when a direct target is refused.
      blockers.push(
        t(
          refused.length === 1 ? 'scans.review.blockedOne' : 'scans.review.blockedMany',
          undefined,
          { count: refused.length }
        )
      )
    }
    const wf = workflow.data
    if (wf?.blocking) {
      // What a run cannot get past (targets that cannot be resolved, a step
      // that is not valid). Missing tools and sensors are not here: the
      // preview already reads them as skips (asRunPreview).
      const why =
        (wf.nodes ?? []).map((n) => n.blocking?.message).find((m): m is string => !!m) ??
        wf.targets?.error?.message
      const msg = why
        ? t('scans.review.workflowWouldNotStartWhy', undefined, { why })
        : t('scans.review.workflowWouldNotStart')
      blockers.push(msg)
      otherBlockers.push(msg)
    } else if (wf && wf.toolSkips > 0) {
      // A scan runs what is supported: steps no tool or sensor here runs are
      // skipped, never a reason to refuse the scan.
      const why =
        (wf.nodes ?? [])
          .map((n) => (n.skipped?.code !== 'DEPTH_SKIPPED' ? n.skipped?.message : undefined))
          .find((m): m is string => !!m) ?? ''
      warnings.push(
        wf.noStepRuns
          ? t('scans.review.noStepRuns', undefined, { why })
          : t('scans.review.stepsSkipped', undefined, { count: wf.toolSkips, why })
      )
    }
    const windows = wf?.targets?.windows
    // Windows decide when a scan runs, never whether it can be saved (a scan
    // can always be created): the run is what the trigger refuses, so this
    // is a warning, and the wizard saves such a scan without running it.
    const neverCount = Math.max(windows?.never_count ?? 0, zoneNeverCount)
    if (neverCount > 0) {
      warnings.push(
        t(
          'scanWindows.review.never',
          '{n} targets have scan windows that never open; the scan is saved and does not start until a policy changes',
          { n: neverCount }
        )
      )
    }
    if ((windows?.waiting_count ?? 0) > 0) {
      warnings.push(
        t(
          'scanWindows.review.waiting',
          '{n} targets wait for their scan windows; they are scanned when their windows open',
          { n: windows?.waiting_count ?? 0 }
        )
      )
    }
    if (form.targets.assetGroupIds.length > 0) {
      warnings.push(t('scans.review.groupsResolved'))
    }
    if (form.targets.selection) {
      warnings.push(t('scans.targetsStep.ruleAtRun'))
    }
    if (scope.error) {
      warnings.push(t('scans.scope.unavailable'))
    }
    const allowedCount = (scope.results ?? []).filter((r) => r.allowed).length
    return {
      blockers,
      otherBlockers,
      allowedCount,
      warnings,
      refused,
      neverCount,
      scope,
      workflow,
      targets,
    }
  }, [form, scope, workflow, targets, zoneNeverCount, t])
}
