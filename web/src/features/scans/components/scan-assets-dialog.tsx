/**
 * Scan Assets Dialog
 *
 * Confirmation dialog for the attack-surface "scan these assets now" flow.
 * Given a set of inventory assets, it shows the target count, warns about
 * skipped / large / capped sets, offers a scanner picker and, folded, where
 * the scan runs (sensors, zone) and its profile, then triggers POST
 * /api/v1/scans/quick with the asset ids: the server names each asset and
 * refuses any the caller may not scan, so the typed names shown here are
 * only a preview.
 *
 * Distinct from {@link ./quick-scan-dialog QuickScanDialog}, which takes
 * free-text targets. This one is driven by a list of assets.
 */

'use client'

import { useId, useMemo, useState } from 'react'
import { useTranslation } from '@/context/i18n-provider'
import { useRouter } from 'next/navigation'
import { Badge } from '@/components/ui/badge'
import { toast } from 'sonner'
import { AlertTriangle, ChevronDown, Wifi } from 'lucide-react'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { cn } from '@/lib/utils'
import { isContextId, hrefWith } from '@/lib/context-link'
import { Permission, useHasPermission } from '@/lib/permissions'
import { useScanZones } from '@/lib/api/scan-zone-hooks'
import { ScanZonePicker } from '@/features/scan-zones'
import type { SensorPreference } from '../types'
import { ScanProfileField, SensorPreferenceField } from './new-scan/placement-fields'
import { FormDialog, FormField, FormStack } from '@/features/shared/components/forms'
import { ApiClientError, getErrorMessage } from '@/lib/api/error-handler'
import { invalidateScanRunsCache, useQuickScan } from '@/lib/api/scan-workflow-hooks'
import { refusedFromError, ScopeRefusalPanel, type ScopeRefusal } from '@/features/scope'
import { SelectionSummary, type ScanReadiness } from './target-picker/selection-summary'
import { ScannerSelect, useScannerOptions } from './scanner-select'

/** Backend hard cap on targets per quick scan (see POST /scans/quick, 1..1000). */
const MAX_TARGETS = 1000
/** Above this many targets we treat the run as "large" and warn explicitly. */
const LARGE_SET_THRESHOLD = 100
/** How many targets to preview in the dialog before truncating. */
const PREVIEW_LIMIT = 8

/**
 * An asset the caller wants to scan. `id` is its inventory asset id: the
 * request sends the id and the server names the asset. `target` is the
 * address shown in the preview and checked by the live scope check; an
 * empty string means the asset has no usable target and is skipped. A
 * candidate whose id is not an asset id is sent as a typed target.
 */
export interface ScanCandidate {
  id: string
  label: string
  target: string
}

interface ScanAssetsDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  /** The candidate assets to scan (may include unresolvable ones). */
  candidates: ScanCandidate[]
  /** Optional custom heading, e.g. "Scan Network". */
  title?: string
  /** Called after a scan is successfully triggered. */
  onSuccess?: () => void
  /**
   * Preselect the first scanner with one of these capabilities ("Crawl this
   * site" picks a crawler); the person can still pick another.
   */
  preferCapabilities?: string[]
}

export function ScanAssetsDialog({
  open,
  onOpenChange,
  candidates,
  title,
  onSuccess,
  preferCapabilities,
}: ScanAssetsDialogProps) {
  const { t } = useTranslation()
  const router = useRouter()
  const [picked, setScannerName] = useState('')
  // The same request ScannerSelect makes (one SWR key), read for the preference.
  const { options: scannerChoices } = useScannerOptions()
  const preferred = useMemo(
    () =>
      preferCapabilities?.length
        ? (scannerChoices.find((tool) =>
            tool.capabilities?.some((c) => preferCapabilities.includes(c))
          )?.name ?? '')
        : '',
    [scannerChoices, preferCapabilities]
  )
  const scannerName = picked || preferred
  const [isSubmitting, setIsSubmitting] = useState(false)
  const [refused, setRefused] = useState<ScopeRefusal[]>([])
  const [readiness, setReadiness] = useState<ScanReadiness | null>(null)
  const { trigger: quickScan } = useQuickScan()
  // Where it runs and its profile: folded, defaults already right.
  const [moreOpen, setMoreOpen] = useState(false)
  const [sensorPreference, setSensorPreference] = useState<SensorPreference>('auto')
  const [zoneId, setZoneId] = useState<string | null>(null)
  const [profileId, setProfileId] = useState<string | undefined>(undefined)
  const canReadZones = useHasPermission(Permission.ScanZonesRead)
  const { data: zonesData } = useScanZones(open && canReadZones)
  const zones = zonesData?.data ?? []

  // Resolve + de-duplicate targets; track how many were unusable.
  const {
    targets,
    picked: pickedCandidates,
    skippedCount,
  } = useMemo(() => resolveCandidates(candidates), [candidates])

  const isOverCap = targets.length > MAX_TARGETS
  const cappedTargets = useMemo(() => targets.slice(0, MAX_TARGETS), [targets])
  const isLargeSet = cappedTargets.length > LARGE_SET_THRESHOLD
  // Nothing the scope check lets through: starting would only be refused.
  const blocked = readiness?.state === 'blocked'
  const { willScan, leftOut } = scanCounts(cappedTargets.length, readiness)
  const canSubmit = cappedTargets.length > 0 && !!scannerName && !isSubmitting && !blocked
  // Why Start is off, read with the button (a blocked scope check explains itself above).
  const reason =
    cappedTargets.length === 0
      ? t('scans.assetsDialog.noTargets')
      : !scannerName
        ? t('scans.err.scanner')
        : undefined
  const targetsLabelId = useId()

  const handleSubmit = async () => {
    if (cappedTargets.length === 0) {
      toast.error(t('scans.assetsDialog.noTargets'))
      return
    }

    setIsSubmitting(true)
    setRefused([])
    try {
      const started = await quickScan({
        ...quickScanTargets(pickedCandidates, cappedTargets),
        scanner_name: scannerName || undefined,
        sensor_preference: sensorPreference === 'auto' ? undefined : sensorPreference,
        scan_zone_id: zoneId ?? undefined,
        profile_id: profileId,
      })
      const runHref = hrefWith('/scans/runs', { run: started?.scan_run_id })

      await invalidateScanRunsCache()
      toast.success(
        leftOut > 0
          ? t('scans.assetsDialog.startedSkipping', undefined, {
              count: willScan,
              skipped: leftOut,
            })
          : willScan === 1
            ? t('scans.assetsDialog.startedOne')
            : t('scans.assetsDialog.startedMany', undefined, { count: willScan }),
        {
          action: {
            label: t('scans.assetsDialog.viewRun'),
            onClick: () => router.push(runHref),
          },
        }
      )
      onSuccess?.()
      onOpenChange(false)
    } catch (error) {
      const scopeRefused = refusedFromError(error)
      if (scopeRefused.length > 0) {
        setRefused(scopeRefused)
        return
      }
      if (error instanceof ApiClientError && error.statusCode === 429) {
        toast.error(t('scans.assetsDialog.rateLimit'))
      } else if (error instanceof ApiClientError && error.statusCode === 400) {
        toast.error(getErrorMessage(error, t('scans.assetsDialog.rejected')))
      } else {
        toast.error(getErrorMessage(error, t('scans.assetsDialog.startFailed')))
      }
    } finally {
      setIsSubmitting(false)
    }
  }

  return (
    <FormDialog
      open={open}
      onOpenChange={onOpenChange}
      title={title ?? t('scans.assetsDialog.title')}
      description={
        cappedTargets.length === 0
          ? t('scans.assetsDialog.noAddress')
          : willScan === 0
            ? t('scans.assetsDialog.nothingScanned')
            : leftOut > 0
              ? t('scans.assetsDialog.runSkipping', undefined, {
                  count: willScan,
                  skipped: leftOut,
                })
              : willScan === 1
                ? t('scans.assetsDialog.runOne')
                : t('scans.assetsDialog.runMany', undefined, { count: willScan })
      }
      onSubmit={() => void handleSubmit()}
      submitting={isSubmitting}
      canSubmit={canSubmit}
      reason={reason}
      submitLabel={
        isSubmitting ? (
          t('scans.common.starting')
        ) : (
          <>
            <Wifi aria-hidden />
            {t('scans.quick.start')}
          </>
        )
      }
      data-testid="scan-assets-dialog"
    >
      <FormStack>
        {/* Target preview */}
        {cappedTargets.length > 0 && (
          <div
            role="group"
            aria-labelledby={targetsLabelId}
            className="flex min-w-0 flex-col gap-1.5"
          >
            <p id={targetsLabelId} className="text-dense font-medium">
              {t('scans.assetsDialog.targets')}
            </p>
            <div className="flex max-h-40 flex-wrap gap-2 overflow-y-auto rounded-md border p-3">
              {cappedTargets.slice(0, PREVIEW_LIMIT).map((target) => (
                <Badge // label-ok: a scan target (host name, address or range) is an identifier
                  key={target}
                  variant="secondary"
                  className="font-mono"
                >
                  {target}
                </Badge>
              ))}
              {cappedTargets.length > PREVIEW_LIMIT && (
                <Badge variant="outline">
                  {t('scans.assetsDialog.more', undefined, {
                    count: cappedTargets.length - PREVIEW_LIMIT,
                  })}
                </Badge>
              )}
            </div>
          </div>
        )}

        {/* Guards / warnings */}
        {skippedCount > 0 && (
          <p className="text-xs text-muted-foreground">
            {t(
              skippedCount === 1
                ? 'scans.assetsDialog.skippedOne'
                : 'scans.assetsDialog.skippedMany',
              undefined,
              { count: skippedCount }
            )}
          </p>
        )}
        {isOverCap && (
          <div className="flex items-start gap-2 rounded-md border border-warning/40 bg-warning/10 p-3 text-xs">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warning" />
            <span>
              {t('scans.assetsDialog.overCap', undefined, {
                count: targets.length,
                max: MAX_TARGETS,
              })}
            </span>
          </div>
        )}
        {isLargeSet && (
          <div className="flex items-start gap-2 rounded-md border border-warning/40 bg-warning/10 p-3 text-xs">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warning" />
            <span>{t('scans.assetsDialog.large', undefined, { count: cappedTargets.length })}</span>
          </div>
        )}

        {/* Scanner: the tool registry's active scanners */}
        <FormField id="scan-assets-scanner" label={t('scans.basic.scanner')}>
          {(control) => (
            <ScannerSelect {...control} value={scannerName} onChange={setScannerName} />
          )}
        </FormField>

        <Collapsible open={moreOpen} onOpenChange={setMoreOpen}>
          <CollapsibleTrigger className="flex w-full items-center gap-2 border-t py-2 text-sm text-muted-foreground transition-colors hover:text-foreground">
            <ChevronDown
              className={cn('h-4 w-4 transition-transform', moreOpen && 'rotate-180')}
              aria-hidden
            />
            {t('scans.assetsDialog.moreOptions')}
          </CollapsibleTrigger>
          <CollapsibleContent className="flex flex-col gap-4 pt-3">
            <SensorPreferenceField
              value={sensorPreference}
              onChange={setSensorPreference}
              idPrefix="scan-assets-sensor"
            />
            {canReadZones && zones.length > 0 && (
              <ScanZonePicker
                id="scan-assets-zone"
                zones={zones}
                value={zoneId}
                onChange={setZoneId}
              />
            )}
            <ScanProfileField id="scan-assets-profile" value={profileId} onChange={setProfileId} />
          </CollapsibleContent>
        </Collapsible>

        {refused.length > 0 ? (
          <ScopeRefusalPanel refused={refused} />
        ) : (
          // The same live scope check as New Scan and Quick scan.
          <SelectionSummary
            targets={cappedTargets}
            chips={cappedTargets.map((target) => ({
              key: target,
              label: target,
              kind: 'typed' as const,
            }))}
            groupCount={0}
            invalidCount={0}
            scannerName={scannerName}
            onReadinessChange={setReadiness}
          />
        )}
      </FormStack>
    </FormDialog>
  )
}

/**
 * How many of the targets will run and how many the scope check leaves out,
 * from the check's own answer. Without an answer for exactly these targets
 * (not in yet, no permission to check, an older selection) every target
 * counts: the number is never smaller than what the server will run. Names
 * that do not resolve stay counted; only a refusal is called skipped.
 */
export function scanCounts(
  total: number,
  readiness: ScanReadiness | null
): { willScan: number; leftOut: number } {
  if (!readiness || readiness.state === 'unknown') return { willScan: total, leftOut: 0 }
  const answered = readiness.scannable + readiness.unresolved.length + readiness.refused
  if (answered !== total) return { willScan: total, leftOut: 0 }
  if (readiness.state === 'blocked') return { willScan: 0, leftOut: readiness.refused }
  return { willScan: total - readiness.refused, leftOut: readiness.refused }
}

/**
 * The usable candidates, de-duplicated by target, in order, with the count of
 * those that have no target.
 */
export function resolveCandidates(candidates: ScanCandidate[]): {
  targets: string[]
  picked: ScanCandidate[]
  skippedCount: number
} {
  const seen = new Set<string>()
  const targets: string[] = []
  const picked: ScanCandidate[] = []
  let skippedCount = 0
  for (const c of candidates) {
    const target = c.target?.trim()
    if (!target) {
      skippedCount += 1
      continue
    }
    if (seen.has(target)) continue
    seen.add(target)
    targets.push(target)
    picked.push(c)
  }
  return { targets, picked, skippedCount }
}

/**
 * What the request names: the asset ids of the picked candidates (the server
 * names them and checks each against the caller's scope), and as typed
 * targets only those whose id is not an asset id. `allowed` caps the set.
 */
export function quickScanTargets(
  picked: ScanCandidate[],
  allowed: string[]
): { asset_ids?: string[]; targets?: string[] } {
  const keep = new Set(allowed)
  const assetIds: string[] = []
  const typed: string[] = []
  for (const c of picked) {
    const target = c.target.trim()
    if (!keep.has(target)) continue
    if (isContextId(c.id)) assetIds.push(c.id)
    else typed.push(target)
  }
  return {
    asset_ids: assetIds.length ? assetIds : undefined,
    targets: typed.length ? typed : undefined,
  }
}
