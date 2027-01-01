import type {
  Sensor,
  SensorProduct,
  SensorRole,
  SensorState,
  SensorVersionStatus,
} from '@/lib/api/sensor-types'
import { sensorRoleOf } from '@/lib/api/sensor-types'
import type { ScanZone } from '@/lib/api/scan-zone-types'

import type { Tr } from './format'
import { dispatchTools, sensorCapacity, sustainedOverload } from './capabilities'
import { configHealthNeedsAttention } from './config-report'
import { postureIssues } from './posture'
import { canTakeJobs, sensorState, SENSOR_STATES, type FleetThresholds } from './sensor-state'
import {
  compareSensorVersions,
  DEFAULT_SENSOR_PRODUCT,
  normalizeSensorVersion,
  releaseLineOf,
  sensorSdkVersion,
  sensorSdkVersionKey,
  sensorVersionStatus,
} from './sensor-version'

/**
 * What the platform judges sensor versions against (GET /sensors/stats): the
 * sensor products, each with its own release line, and the SDK entries.
 */
export interface ReleaseChannel {
  products?: SensorProduct[]
  /** The newest SDK release (informational; null when not set). */
  sdkLatest?: string | null
  /** SDK releases with a published security advisory. */
  sdkAdvisories?: string[]
}

/** The version status of a sensor against its own product's release line. */
export function versionStatusIn(sensor: Sensor, channel: ReleaseChannel): SensorVersionStatus {
  const line = releaseLineOf(sensor, channel.products)
  return sensorVersionStatus(sensor, line.latest, line.min)
}

/** The scanning sensor's release line, for the fleet summary. */
export function scanningSensorLine(channel: ReleaseChannel) {
  return releaseLineOf({ product: DEFAULT_SENSOR_PRODUCT }, channel.products)
}

/** What a health reason is about, for the "Needs attention" caption. */
export type AttentionKind =
  | 'offline'
  | 'backlog'
  | 'key'
  | 'version'
  | 'sdk'
  | 'heartbeat'
  | 'tools'
  | 'content'
  | 'preflight'
  | 'posture'
  | 'storage'
  | 'overloaded'
  | 'refused'
  | 'other'
  | 'error'

/** The catalog key of each attention kind's word ("storage full"). */
export const ATTENTION_WORDS: Record<AttentionKind, string> = {
  offline: 'sensors.health.attention.offline',
  backlog: 'sensors.health.attention.backlog',
  key: 'sensors.health.attention.key',
  version: 'sensors.health.attention.version',
  sdk: 'sensors.health.attention.sdk',
  heartbeat: 'sensors.health.attention.heartbeat',
  tools: 'sensors.health.attention.tools',
  content: 'sensors.health.attention.content',
  preflight: 'sensors.health.attention.preflight',
  posture: 'sensors.health.attention.posture',
  storage: 'sensors.health.attention.storage',
  overloaded: 'sensors.health.attention.overloaded',
  refused: 'sensors.health.attention.refused',
  error: 'sensors.health.attention.error',
  other: 'sensors.health.attention.other',
}

/**
 * The states of an enabled sensor that is not connected: it stopped
 * heartbeating, or never connected after it was created. Each needs someone
 * to look at the host ("Idle" is a one-shot sensor between runs, not a fault).
 */
export const NOT_CONNECTED_STATES: SensorState[] = ['stale', 'offline', 'never_connected']

function attentionKindsOf(
  sensor: Sensor,
  channel: ReleaseChannel,
  state: SensorState
): AttentionKind[] {
  const kinds: AttentionKind[] = []
  if (NOT_CONNECTED_STATES.includes(state)) kinds.push('offline')
  for (const r of sensor.health_reasons ?? []) {
    const kind: AttentionKind = r.code.startsWith('outbox_')
      ? 'backlog'
      : r.code.startsWith('key_') || r.code === 'identity_cloned'
        ? 'key'
        : r.code === 'version_unsupported'
          ? 'version'
          : r.code === 'sdk_advisory' || r.code === 'sdk_unsupported'
            ? 'sdk'
            : r.code === 'heartbeat_late' || r.code === 'control_slow'
              ? 'heartbeat'
              : r.code === 'no_tools'
                ? 'tools'
                : r.code.startsWith('content_')
                  ? 'content'
                  : r.code.startsWith('config_')
                    ? 'preflight'
                    : r.code === 'work_refused'
                      ? 'refused'
                      : r.code === 'error_reported'
                        ? 'error'
                        : r.code === 'stopped_claiming'
                          ? 'storage'
                          : // A reason this page has no word for still counts: the
                            // API calls the sensor degraded, so it needs attention.
                            'other'
    if (!kinds.includes(kind)) kinds.push(kind)
  }
  // The sensor's own setup checks and its security posture count too: the
  // drawer lists them as issues, so the fleet must not call the sensor fine.
  if (configHealthNeedsAttention(sensor.config_health) && !kinds.includes('preflight')) {
    kinds.push('preflight')
  }
  if (postureIssues(sensor).length > 0) kinds.push('posture')
  if (sustainedOverload(sensor) !== null) kinds.push('overloaded')
  // Older APIs send no reasons: derive what the page can see itself.
  if (!sensor.health_reasons) {
    if (sensor.outbox_warning) kinds.push('backlog')
    if (versionStatusIn(sensor, channel) === 'unsupported') {
      kinds.push('version')
    }
  }
  return kinds
}

/** What needs attention on one sensor (the words of the "Needs attention" caption). */
export function sensorAttentionKinds(
  sensor: Sensor,
  channel: ReleaseChannel,
  state: SensorState
): AttentionKind[] {
  return isEnabled(state) ? attentionKindsOf(sensor, channel, state) : []
}

function isEnabled(state: SensorState): boolean {
  return state !== 'disabled' && state !== 'revoked'
}

/**
 * An enabled sensor with something to fix (the "Needs attention" metric): not
 * connected, a health reason the API reports (backlog, key, version, SDK
 * advisory, heartbeat, tools, content, failed preflight, errors), or below
 * its product's minimum.
 */
export function needsAttention(
  sensor: Sensor,
  now: number,
  thresholds: FleetThresholds | undefined,
  channel: ReleaseChannel
): boolean {
  const state = sensorState(sensor, now, thresholds)
  return isEnabled(state) && attentionKindsOf(sensor, channel, state).length > 0
}

/** A sensor added this long ago that never connected is likely an install that never happened. */
export const CLEANUP_NEVER_CONNECTED_SECONDS = 24 * 3600
/** A sensor offline this long is likely gone for good. */
export const CLEANUP_OFFLINE_SECONDS = 7 * 24 * 3600

/**
 * A sensor to review for removal: added over a day ago and never connected,
 * or offline (or stale) for over a week. Disabled and revoked sensors are an
 * admin's decision already, and a CI sensor connects only while it runs.
 */
export function isCleanupCandidate(
  sensor: Pick<
    Sensor,
    | 'status'
    | 'health'
    | 'last_seen_at'
    | 'created_at'
    | 'type'
    | 'execution_mode'
    | 'state'
    | 'health_reasons'
    | 'outbox_warning'
  >,
  now: number,
  thresholds?: FleetThresholds
): boolean {
  const state = sensorState(sensor, now, thresholds)
  const age = (iso: string | null | undefined) => {
    const ms = iso ? new Date(iso).getTime() : NaN
    return Number.isNaN(ms) ? null : (now - ms) / 1000
  }
  if (state === 'never_connected') {
    const created = age(sensor.created_at)
    return created !== null && created > CLEANUP_NEVER_CONNECTED_SECONDS
  }
  if (state === 'offline' || state === 'stale') {
    const seen = age(sensor.last_seen_at)
    return seen !== null && seen > CLEANUP_OFFLINE_SECONDS
  }
  return false
}

export interface FleetSummary {
  total: number
  /** Not disabled or revoked. */
  enabled: number
  byState: Record<SensorState, number>
  /** Long-running and online, degraded or late: the platform can dispatch to them. */
  canTakeJobs: number
  needsAttention: number
  attentionKinds: AttentionKind[]
  /** Below the latest release (unsupported included). */
  updates: number
  unsupported: number
  jobsRunning: number
  jobSlots: number
  /**
   * Zones with at least one sensor that can take jobs (when zones exist).
   * `late` names the covered ones whose sensors all missed a heartbeat.
   */
  zones: { total: number; covered: number; uncovered: string[]; late: string[] } | null
  /** Sensors still on the deprecated protocol v1 (RFC-029): what the v1 filter shows. */
  protocolV1: number
  /** Whether any sensor reports protocol telemetry (the API sends it). */
  hasProtocolInfo: boolean
  /** Sensors to review for removal (isCleanupCandidate). */
  cleanup: number
}

/** The protocol a sensor last spoke, from the API's telemetry (RFC-029). */
export type SensorProtocolFilter = 'v2' | 'v1' | 'unknown'

export function sensorProtocolOf(sensor: Pick<Sensor, 'protocol'>): SensorProtocolFilter {
  if (!sensor.protocol) return 'unknown'
  return sensor.protocol.deprecated || sensor.protocol.version < 2 ? 'v1' : 'v2'
}

/** The health strip's numbers, computed over the rows the table shows. */
export function summarizeFleet(
  sensors: Sensor[],
  now: number,
  thresholds: FleetThresholds | undefined,
  channel: ReleaseChannel,
  zones?: Pick<ScanZone, 'id' | 'name' | 'sensor_ids'>[]
): FleetSummary {
  const byState = Object.fromEntries(SENSOR_STATES.map((s) => [s, 0])) as Record<
    SensorState,
    number
  >
  const attentionKinds: AttentionKind[] = []
  let can = 0
  let attention = 0
  let updates = 0
  let unsupported = 0
  let jobsRunning = 0
  let jobSlots = 0
  let protocolV1 = 0
  let hasProtocolInfo = false
  let cleanup = 0
  const ready = new Set<string>()
  const onTime = new Set<string>()
  for (const s of sensors) {
    const state = sensorState(s, now, thresholds)
    byState[state]++
    if (canTakeJobs(s, now, thresholds)) {
      can++
      ready.add(s.id)
      if (state !== 'late') onTime.add(s.id)
      jobsRunning += s.current_jobs ?? 0
      jobSlots += sensorCapacity(s).effective
    }
    if (s.protocol) hasProtocolInfo = true
    if (isCleanupCandidate(s, now, thresholds)) cleanup++
    if (sensorProtocolOf(s) === 'v1') protocolV1++
    if (isEnabled(state)) {
      const kinds = attentionKindsOf(s, channel, state)
      if (kinds.length) attention++
      for (const k of kinds) if (!attentionKinds.includes(k)) attentionKinds.push(k)
    }
    const vs = versionStatusIn(s, channel)
    if (vs === 'update_available' || vs === 'unsupported') updates++
    if (vs === 'unsupported') unsupported++
  }
  const zoneSummary =
    zones && zones.length > 0
      ? (() => {
          const uncovered = zones
            .filter((z) => !z.sensor_ids.some((id) => ready.has(id)))
            .map((z) => z.name)
          const late = zones
            .filter(
              (z) =>
                z.sensor_ids.some((id) => ready.has(id)) &&
                !z.sensor_ids.some((id) => onTime.has(id))
            )
            .map((z) => z.name)
          return {
            total: zones.length,
            covered: zones.length - uncovered.length,
            uncovered,
            late,
          }
        })()
      : null
  return {
    total: sensors.length,
    enabled: sensors.length - byState.disabled - byState.revoked,
    byState,
    canTakeJobs: can,
    needsAttention: attention,
    attentionKinds,
    updates,
    unsupported,
    jobsRunning,
    jobSlots,
    zones: zoneSummary,
    protocolV1,
    hasProtocolInfo,
    cleanup,
  }
}

/** Execution mode facet: long-running daemons vs one-shot CI runs. */
export type SensorModeFilter = 'daemon' | 'ci'

/**
 * Local policy facet (api RFC-040 §5.7): what the sensor reports. "unknown"
 * is a sensor that never reported one (an SDK before RFC-040).
 */
export type SensorPolicyFilter = 'enforced' | 'absent' | 'paused' | 'unknown'

export const SENSOR_POLICY_FILTERS: SensorPolicyFilter[] = [
  'enforced',
  'absent',
  'paused',
  'unknown',
]

/** The local policy facet value of a sensor. */
export function sensorPolicyOf(sensor: Pick<Sensor, 'local_policy'>): SensorPolicyFilter {
  switch (sensor.local_policy?.state) {
    case 'enforced':
      return 'enforced'
    case 'absent':
      return 'absent'
    case 'paused':
      return 'paused'
    default:
      return 'unknown'
  }
}

export interface FleetFilters {
  q: string
  roles: SensorRole[]
  states: SensorState[]
  versions: SensorVersionStatus[]
  modes: SensorModeFilter[]
  protocols: SensorProtocolFilter[]
  /** Local policy states; "absent" + "unknown" is "no local policy". */
  policies: SensorPolicyFilter[]
  /** Exact SDK versions ("v0.9.0") or "unknown", as GET /sensors?sdk_version= takes them. */
  sdkVersions: string[]
  /** The "Needs attention" metric. */
  attention: boolean
  /** Sensors to review for removal (isCleanupCandidate). */
  cleanup?: boolean
}

export const EMPTY_FLEET_FILTERS: FleetFilters = {
  q: '',
  roles: [],
  states: [],
  versions: [],
  modes: [],
  protocols: [],
  policies: [],
  sdkVersions: [],
  attention: false,
}

/** Number of facets in use (for the Filters button badge). */
export function activeFilterCount(f: FleetFilters): number {
  return (
    f.roles.length +
    f.states.length +
    f.versions.length +
    f.modes.length +
    f.protocols.length +
    f.policies.length +
    f.sdkVersions.length +
    (f.attention ? 1 : 0) +
    (f.cleanup ? 1 : 0)
  )
}

function searchText(s: Sensor): string {
  return [
    s.name,
    s.description,
    s.hostname,
    s.ip_address,
    normalizeSensorVersion(s.version),
    sensorSdkVersion(s),
    ...dispatchTools(s),
  ]
    .filter(Boolean)
    .join(' ')
    .toLowerCase()
}

/** The rows the table shows: every facet narrows (AND), values within one widen (OR). */
export function filterSensors(
  sensors: Sensor[],
  f: FleetFilters,
  now: number,
  thresholds: FleetThresholds | undefined,
  channel: ReleaseChannel
): Sensor[] {
  const q = f.q.trim().toLowerCase()
  return sensors.filter((s) => {
    if (q && !searchText(s).includes(q)) return false
    if (f.roles.length && !f.roles.includes(sensorRoleOf(s.type))) return false
    if (f.states.length && !f.states.includes(sensorState(s, now, thresholds))) return false
    if (f.versions.length && !f.versions.includes(versionStatusIn(s, channel))) {
      return false
    }
    if (f.modes.length) {
      const mode: SensorModeFilter = s.execution_mode === 'standalone' ? 'ci' : 'daemon'
      if (!f.modes.includes(mode)) return false
    }
    if (f.protocols.length && !f.protocols.includes(sensorProtocolOf(s))) return false
    if (f.policies.length && !f.policies.includes(sensorPolicyOf(s))) return false
    if (f.sdkVersions.length && !f.sdkVersions.includes(sensorSdkVersionKey(s))) return false
    if (f.attention && !needsAttention(s, now, thresholds, channel)) return false
    if (f.cleanup && !isCleanupCandidate(s, now, thresholds)) return false
    return true
  })
}

export type FleetGroupBy = 'none' | 'zone' | 'role' | 'version'

export interface SensorGroup {
  key: string
  label: string
  sensors: Sensor[]
  /** The zone, when grouping by zone ("No zone" has none). */
  zone?: Pick<ScanZone, 'id' | 'name' | 'ranges' | 'sensor_ids'>
}

const NO_ZONE = '__none__'
const NO_VERSION = '__none__'

/**
 * Groups for the table. By zone, a sensor goes under its first zone (zones in
 * name order) so every row appears once; sensors in no zone come last. By
 * version, newest first and "Not reported" last.
 */
export function groupSensors(
  sensors: Sensor[],
  by: FleetGroupBy,
  zones: Pick<ScanZone, 'id' | 'name' | 'ranges' | 'sensor_ids'>[] = [],
  tr?: Tr
): SensorGroup[] {
  const L = (key: string, en: string) => (tr ? tr(key) : en)
  if (by === 'none')
    return [{ key: 'all', label: L('sensors.list.group.all', 'All sensors'), sensors }]

  if (by === 'role') {
    const scanners = sensors.filter((s) => sensorRoleOf(s.type) === 'scanner')
    const collectors = sensors.filter((s) => sensorRoleOf(s.type) === 'collector')
    return [
      { key: 'scanner', label: L('sensors.list.group.scanners', 'Scanners'), sensors: scanners },
      {
        key: 'collector',
        label: L('sensors.list.group.collectors', 'Collectors'),
        sensors: collectors,
      },
    ].filter((g) => g.sensors.length > 0)
  }

  if (by === 'version') {
    const groups = new Map<string, Sensor[]>()
    for (const s of sensors) {
      const v = normalizeSensorVersion(s.version) ?? NO_VERSION
      groups.set(v, [...(groups.get(v) ?? []), s])
    }
    const keys = [...groups.keys()].sort((a, b) => {
      if (a === NO_VERSION) return 1
      if (b === NO_VERSION) return -1
      const c = compareSensorVersions(b, a)
      return c === null ? a.localeCompare(b) : c
    })
    return keys.map((k) => ({
      key: k,
      label: k === NO_VERSION ? L('sensors.list.group.noVersion', 'Not reported') : k,
      sensors: groups.get(k) ?? [],
    }))
  }

  // by zone
  const ordered = [...zones].sort((a, b) => a.name.localeCompare(b.name))
  const zoneOf = new Map<string, string>()
  for (const z of ordered) {
    for (const id of z.sensor_ids) if (!zoneOf.has(id)) zoneOf.set(id, z.id)
  }
  const buckets = new Map<string, Sensor[]>()
  for (const s of sensors) {
    const k = zoneOf.get(s.id) ?? NO_ZONE
    buckets.set(k, [...(buckets.get(k) ?? []), s])
  }
  const out: SensorGroup[] = []
  for (const z of ordered) {
    const rows = buckets.get(z.id)
    if (rows?.length) out.push({ key: z.id, label: z.name, sensors: rows, zone: z })
  }
  const rest = buckets.get(NO_ZONE)
  if (rest?.length)
    out.push({ key: NO_ZONE, label: L('sensors.list.group.noZone', 'No zone'), sensors: rest })
  return out
}
