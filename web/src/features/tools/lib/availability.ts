/**
 * Tool availability helpers (server/docs/architecture/tool-availability.md).
 *
 * One reading of GET /api/v1/tools?include=availability for every place that
 * shows or picks a tool: the Tools page, the scan and workflow tool pickers,
 * the sensor detail and the Capabilities page. The data is what the sensors
 * report, so it is advice: the API still checks each scan at trigger and
 * claim time.
 */

import type { PillTone } from '@/features/shared'
import type {
  ToolAvailabilityItem,
  ToolAvailabilitySensor,
  ToolAvailabilityStatus,
} from '@/lib/api/tool-types'

export const TOOL_AVAILABILITY_STATUSES: ToolAvailabilityStatus[] = [
  'ready',
  'outdated',
  'offline_only',
  'no_sensor',
  'disabled',
]

export const TOOL_STATUS_META: Record<
  ToolAvailabilityStatus,
  { label: string; tone: PillTone; description: string }
> = {
  ready: {
    label: 'Ready',
    tone: 'success',
    description: 'At least one online sensor has the tool and may run it.',
  },
  outdated: {
    label: 'Outdated',
    tone: 'warning',
    description:
      'Online sensors have the tool, but every one of them runs a version below the minimum. Scans still run.',
  },
  offline_only: {
    label: 'Offline only',
    tone: 'warning',
    description: 'Sensors have the tool, but none of them is online now.',
  },
  no_sensor: {
    label: 'No sensor',
    tone: 'muted',
    description: 'No sensor of this organization has the tool (or may run it).',
  },
  disabled: {
    label: 'Disabled',
    tone: 'muted',
    description: 'Switched off for this organization.',
  },
}

/** Exclusion reasons, as the API names them. */
export const TOOL_EXCLUSION_LABEL: Record<
  NonNullable<ToolAvailabilitySensor['excluded']>,
  string
> = {
  grant: 'not allowed by its grant',
  local_policy: 'refused by its local policy',
}

/** The web app's translator (useTranslation().t). */
type Translate = (key: string, fallback?: string, vars?: Record<string, string | number>) => string

/** A status as a short label in the viewer's language. */
export function toolStatusLabel(status: ToolAvailabilityStatus, t: Translate): string {
  return t(`scans.tools.status.${status}`, TOOL_STATUS_META[status].label)
}

/** What a status means, in the viewer's language. */
export function toolStatusDescription(status: ToolAvailabilityStatus, t: Translate): string {
  return t(`scans.tools.status.${status}.description`, TOOL_STATUS_META[status].description)
}

/** Why a sensor may not run the tool, in the viewer's language. */
export function toolExclusionLabel(
  reason: NonNullable<ToolAvailabilitySensor['excluded']>,
  t: Translate
): string {
  return t(`scans.tools.excluded.${reason}`, TOOL_EXCLUSION_LABEL[reason])
}

/** Whether a scan job for the tool can be dispatched now (ready or outdated). */
export function isRunnable(item: Pick<ToolAvailabilityItem, 'status'>): boolean {
  return item.status === 'ready' || item.status === 'outdated'
}

/** Whether any sensor reports the tool, allowed to run it or not. */
export function onAnySensor(
  item: Pick<ToolAvailabilityItem, 'sensors_total' | 'sensors_excluded'>
): boolean {
  return item.sensors_total + item.sensors_excluded > 0
}

/** The items by tool name. */
export function availabilityByName(
  items: ToolAvailabilityItem[] | undefined
): Map<string, ToolAvailabilityItem> {
  return new Map((items ?? []).map((i) => [i.name, i]))
}

/** The tool's name as people read it. */
export function toolDisplayName(item: Pick<ToolAvailabilityItem, 'name' | 'tool'>): string {
  return item.tool?.display_name || item.name
}

/**
 * Why a scan with this tool cannot run now, in one sentence in the viewer's
 * language ("No online sensor has checkov"), or null when it can. inZone: the
 * view was limited to a scan zone's sensors.
 */
export function toolUnavailableReason(
  item: ToolAvailabilityItem | undefined,
  t: Translate,
  inZone = false
): string | null {
  if (!item || isRunnable(item)) return null
  // The name people read (Nuclei), not the registry key (nuclei).
  const tool = toolDisplayName(item)
  switch (item.status) {
    case 'disabled':
      return item.in_catalog
        ? t('scans.tools.unavailable.disabled', '{tool} is switched off for this organization', {
            tool,
          })
        : t('scans.tools.unavailable.notInCatalog', '{tool} is not in the tool catalog', { tool })
    case 'offline_only':
      return inZone
        ? t(
            'scans.tools.unavailable.offlineInZone',
            'No online sensor in this zone has {tool} ({count} offline)',
            { tool, count: item.sensors_total }
          )
        : t('scans.tools.unavailable.offline', 'No online sensor has {tool} ({count} offline)', {
            tool,
            count: item.sensors_total,
          })
    default:
      if (item.sensors_excluded > 0) {
        return inZone
          ? t(
              'scans.tools.unavailable.notAllowedInZone',
              'No sensor in this zone may run {tool}: its grant or local policy does not allow it',
              { tool }
            )
          : t(
              'scans.tools.unavailable.notAllowed',
              'No sensor may run {tool}: its grant or local policy does not allow it',
              { tool }
            )
      }
      return inZone
        ? t('scans.tools.unavailable.noSensorInZone', 'No sensor in this zone has {tool}', { tool })
        : t('scans.tools.unavailable.noSensor', 'No sensor has {tool}', { tool })
  }
}

/**
 * "2/3 online"; "none" when no sensor may run the tool. Pass `t` to read it
 * in the viewer's language.
 */
export function sensorsLabel(
  item: Pick<ToolAvailabilityItem, 'sensors_online' | 'sensors_total'>,
  t?: Translate
): string {
  if (item.sensors_total === 0) return t ? t('scans.tools.sensors.none', 'none') : 'none'
  return t
    ? t('scans.tools.sensors.online', '{online}/{total} online', {
        online: item.sensors_online,
        total: item.sensors_total,
      })
    : `${item.sensors_online}/${item.sensors_total} online`
}

/** "v3.4.2", "v3.3.0 – v3.4.2", or "" when no sensor reports a version. */
export function versionsLabel(
  item: Pick<ToolAvailabilityItem, 'min_reported_version' | 'max_reported_version'>
): string {
  const lo = item.min_reported_version
  const hi = item.max_reported_version
  if (!lo || !hi) return ''
  return lo === hi ? lo : `${lo} – ${hi}`
}

/**
 * The tools one sensor reports that it may not run, with why: what the
 * sensor detail marks next to its tool list.
 */
export function sensorToolExclusions(
  items: ToolAvailabilityItem[] | undefined,
  sensorId: string
): Map<string, { reason: NonNullable<ToolAvailabilitySensor['excluded']>; detail?: string }> {
  const out = new Map<
    string,
    { reason: NonNullable<ToolAvailabilitySensor['excluded']>; detail?: string }
  >()
  for (const item of items ?? []) {
    const s = item.sensors.find((x) => x.id === sensorId)
    if (s?.excluded) out.set(item.name, { reason: s.excluded, detail: s.excluded_detail })
  }
  return out
}
