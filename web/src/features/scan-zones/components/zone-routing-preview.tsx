'use client'

import { AlertCircle, AlertTriangle, Info } from 'lucide-react'

import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { SCAN_WINDOW_NEVER_OPENS, WindowWaits } from '@/features/scan-windows'
import { NamesHidden } from '@/features/scans/components/names-hidden'
import { TargetOutcomes } from '@/features/scans/components/target-outcomes'
import {
  isSkipWarning,
  WINDOW_NEVER_OPENS_REASON,
  type SkipGroup,
} from '@/features/scans/lib/skip-groups'
import type { ScanZone, ScanZonePreview, ScanZonePreviewRequest } from '@/lib/api/scan-zone-types'
import { Permission, useHasPermission } from '@/lib/permissions'

import { useZoneRoutingPreview } from '../hooks/use-zone-routing-preview'
import { useZoneSensors } from '../hooks/use-zone-sensors'
import { describeScanZoneError, scanZoneErrorHint } from '../lib/errors'
import { ZoneShareTable } from './zone-share-table'

const AUTOMATIC = 'automatic'
/** The preview's code for a target the scope refuses (zone_preview.go). */
const INVALID_TARGET = 'INVALID_TARGET'

interface ScanZonePickerProps {
  zones: ScanZone[]
  value: string | null | undefined
  onChange: (zoneId: string | null) => void
  id?: string
}

/** "Automatic" (the default: narrowest zone per target) or one zone. */
export function ScanZonePicker({ zones, value, onChange, id = 'scan-zone' }: ScanZonePickerProps) {
  const { t } = useTranslation()
  return (
    <div className="space-y-1.5">
      <Label htmlFor={id}>{t('scans.routing.zonePicker')}</Label>
      <Select
        value={value ?? AUTOMATIC}
        onValueChange={(v) => onChange(v === AUTOMATIC ? null : v)}
      >
        <SelectTrigger id={id} className="w-full sm:w-80">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={AUTOMATIC}>{t('scans.routing.automatic')}</SelectItem>
          {zones.map((z) => (
            <SelectItem key={z.id} value={z.id}>
              {z.is_default ? t('scans.routing.defaultZone', undefined, { name: z.name }) : z.name}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <p className="text-xs text-muted-foreground">
        {value ? t('scans.routing.pinnedHelp') : t('scans.routing.automaticHelp')}
      </p>
    </div>
  )
}

/**
 * The skip groups of a preview. An API older than the groups sends only the
 * per-target rows: they are grouped here by status (excluded rows are not
 * listed there, only counted).
 */
export function previewSkipGroups(data: ScanZonePreview): {
  willScan: number
  groups: SkipGroup[]
} {
  return withNeverOpening(data, previewSkipGroupsRaw(data))
}

/**
 * Targets whose scan windows never open are not scanned either: they count
 * as skipped (with their own reason) and not in "Will scan", so the figures
 * agree with the windows' verdict instead of "Every target will be scanned".
 */
function withNeverOpening(
  data: ScanZonePreview,
  out: { willScan: number; groups: SkipGroup[] }
): { willScan: number; groups: SkipGroup[] } {
  const never = data.windows?.never_count ?? 0
  if (never <= 0 || out.groups.some((g) => g.reason === WINDOW_NEVER_OPENS_REASON)) return out
  const groups: SkipGroup[] = [
    ...out.groups,
    {
      reason: WINDOW_NEVER_OPENS_REASON,
      tone: 'warning' as const,
      count: never,
      targets: (data.windows?.never ?? []).map((w) => w.target).filter((x): x is string => !!x),
    },
  ].sort((a, b) => b.count - a.count)
  return { willScan: Math.max(out.willScan - never, 0), groups }
}

function previewSkipGroupsRaw(data: ScanZonePreview): {
  willScan: number
  groups: SkipGroup[]
} {
  if (data.skipped) {
    return { willScan: data.will_scan ?? 0, groups: data.skipped }
  }
  const uncovered = data.targets.filter((r) => r.status === 'uncovered')
  const byKind = new Map<string, SkipGroup>()
  for (const r of uncovered) {
    const reason = r.kind ?? 'other'
    const g = byKind.get(reason) ?? {
      reason,
      tone: reason === 'unresolved' ? 'info' : 'warning',
      count: 0,
      targets: [],
    }
    g.count++
    g.targets.push(r.target)
    byKind.set(reason, g)
  }
  if (data.excluded_targets > 0) {
    byKind.set('excluded', {
      reason: 'excluded',
      tone: 'info',
      count: data.excluded_targets,
      targets: data.excluded,
    })
  }
  const groups = [...byKind.values()].sort((a, b) => b.count - a.count)
  return { willScan: Math.max(data.resolved_targets - (data.uncovered_targets ?? 0), 0), groups }
}

interface ZoneRoutingPreviewProps {
  request: ScanZonePreviewRequest
  /**
   * The page already lists the targets the scope refuses, in plain words:
   * the server's own refusal text for them is not repeated here.
   */
  refusalsListed?: boolean
  /** Typed targets the user may take out of the scan from the review. */
  removable?: (target: string) => boolean
  onRemove?: (targets: string[]) => void
}

/**
 * What a scan would do if it started now, computed by the API with the
 * trigger's own code (read-only): how many targets it scans, every skipped
 * target grouped by reason, and, when the team has scan zones and targets
 * go to them, each zone's share. Teams without zones see no zone wording.
 */
export function ZoneRoutingPreview({
  request,
  removable,
  onRemove,
  refusalsListed,
}: ZoneRoutingPreviewProps) {
  const { t } = useTranslation()
  const canRead = useHasPermission(Permission.ScanZonesRead)
  const canReadSensors = useHasPermission(Permission.SensorsRead)
  const { byId: sensorsById } = useZoneSensors(canReadSensors)
  const { key, data, error, isLoading } = useZoneRoutingPreview(request, canRead)

  if (!canRead) return null
  if (!key) {
    return <p className="text-sm text-muted-foreground">{t('scans.targetOutcome.addTargets')}</p>
  }
  if (isLoading || !data) {
    if (error) {
      const d = describeScanZoneError(error, t('scans.targetOutcome.previewFailed'))
      return (
        <Alert variant="destructive">
          <AlertCircle className="h-4 w-4" />
          <AlertTitle>{t('scans.targetOutcome.previewFailed')}</AlertTitle>
          <AlertDescription>{d.message}</AlertDescription>
        </Alert>
      )
    }
    return (
      <div className="space-y-2" aria-busy="true">
        <Skeleton className="h-5 w-1/2" />
        <Skeleton className="h-16 w-full" />
      </div>
    )
  }

  const { willScan, groups } = previewSkipGroups(data)
  const zonesUsed = data.zones_enabled && data.zones.length > 0
  const warnings = data.warnings.filter((w) => !isSkipWarning(w))

  return (
    <div className="min-w-0 space-y-3 [overflow-wrap:anywhere]" data-testid="zone-routing-preview">
      {data.windows && (
        // Targets whose windows never open are a skip group below, with the fix.
        <WindowWaits
          waitingCount={data.windows.waiting_count}
          waiting={data.windows.waiting}
          nextOpenAt={data.windows.next_open_at}
        />
      )}

      {data.error &&
        !(data.windows && data.error.code === SCAN_WINDOW_NEVER_OPENS) &&
        !(refusalsListed && data.error.code === INVALID_TARGET) && (
          <Alert variant="destructive" data-testid="zone-preview-refusal">
            <AlertCircle className="h-4 w-4" />
            <AlertTitle>{t('scans.targetOutcome.wouldNotStart')}</AlertTitle>
            <AlertDescription>
              {/* With texts hidden the skip groups below say why. */}
              {!data.text_hidden && <p>{data.error.message}</p>}
              {scanZoneErrorHint(data.error.code) && <p>{scanZoneErrorHint(data.error.code)}</p>}
            </AlertDescription>
          </Alert>
        )}

      <TargetOutcomes
        willScan={willScan}
        groups={groups}
        removable={removable}
        onRemove={onRemove}
      />
      <NamesHidden count={data.names_hidden} text={data.text_hidden} />

      {data.zones_enabled && !data.routed && (
        <p className="flex items-start gap-2 text-sm text-muted-foreground">
          <Info className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
          {t('scans.routing.notRouted')}
        </p>
      )}

      {zonesUsed && (
        <div className="space-y-2">
          <ZoneShareTable
            zones={data.zones}
            sensorsById={sensorsById}
            workflow={request.scan_type === 'workflow'}
          />
          {data.unzoned_targets > 0 && (
            <p className="text-xs text-muted-foreground">
              {t('scans.routing.unzoned', undefined, { count: data.unzoned_targets })}
            </p>
          )}
        </div>
      )}

      {warnings.length > 0 && (
        <ul className="space-y-1 text-xs text-muted-foreground">
          {warnings.map((w, i) => (
            <li key={i} className="flex items-start gap-1.5">
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-warning" aria-hidden />
              <span className="break-words">{w}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

interface ScanRoutingSectionProps {
  /** The team's scan zones; none: no zone picker and no zone wording. */
  zones: ScanZone[]
  value: string | null | undefined
  onChange: (zoneId: string | null) => void
  request: ScanZonePreviewRequest
  removable?: (target: string) => boolean
  onRemove?: (targets: string[]) => void
  refusalsListed?: boolean
  /** Every target is found when the scan runs: there is nothing to preview. */
  foundAtRun?: boolean
}

/**
 * The New / Edit scan block "What this scan covers": the zone picker (only
 * when the team has zones) and the live preview of what Start would do.
 */
export function ScanRoutingSection({
  zones,
  value,
  onChange,
  request,
  removable,
  onRemove,
  refusalsListed,
  foundAtRun,
}: ScanRoutingSectionProps) {
  const { t } = useTranslation()
  if (foundAtRun && zones.length === 0) return null
  return (
    <section
      aria-labelledby="scan-routing-heading"
      className="min-w-0 space-y-4 border-t px-4 py-4 sm:px-6"
      data-testid="new-scan-routing"
    >
      <div>
        <h3 id="scan-routing-heading" className="text-sm font-semibold">
          {t('scans.targetOutcome.title')}
        </h3>
        {!foundAtRun && (
          <p className="text-xs text-muted-foreground">{t('scans.targetOutcome.subtitle')}</p>
        )}
      </div>
      {zones.length > 0 && <ScanZonePicker zones={zones} value={value} onChange={onChange} />}
      {!foundAtRun && (
        <ZoneRoutingPreview
          request={request}
          removable={removable}
          onRemove={onRemove}
          refusalsListed={refusalsListed}
        />
      )}
    </section>
  )
}
