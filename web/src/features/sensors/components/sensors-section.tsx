'use client'

import { useState, useMemo, useCallback, useEffect } from 'react'
import {
  Plus,
  Loader2,
  Download,
  Trash2,
  Layers,
  MoreHorizontal,
  PackageCheck,
  PowerOff,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react'
import { toast } from 'sonner'

import { ScanZonesPanel } from '@/features/scan-zones'
import { getErrorMessage } from '@/lib/api/error-handler'
import { Button } from '@/components/ui/button'
import { FilterSelect } from '@/features/shared/components/filter-select'
import {
  ConfirmDialog,
  ConfirmSample,
  irreversibleTypeToConfirm,
} from '@/components/confirm-dialog'
import { useTranslation } from '@/context/i18n-provider'
import { ActionMenu, type ActionMenuEntry } from '@/components/ui/action-menu'
import { useHeldRows } from '@/hooks/use-held-rows'
import { useIsMobile } from '@/hooks/use-mobile'
import { accessStateOf } from '@/lib/api/access-state'
import { useUrlFilter, useUrlFilterList } from '@/hooks/use-url-param'
import { useNow } from '@/hooks/use-now'
import { exportToCsv } from '@/hooks/use-csv-export'
import { Can, Permission, useHasPermission } from '@/lib/permissions'

import { InstallSensorDialog } from './install-sensor-dialog'
import { AddSensorButton, AddSensorDialog, ApproveSensorButton } from './add-sensor-dialog'
import { SensorInstallFlow } from './sensor-install-flow'
import { EditSensorDialog } from './edit-sensor-dialog'
import { RegenerateKeyDialog } from './regenerate-key-dialog'
import { SensorDetailSheet } from './sensor-detail-sheet'
import { HeldResultsPanel, useHeldResultCount } from './held-results-panel'
import { FleetContentRefreshDialog, contentRefreshTargets } from './sensor-content-cells'
import { SensorTable } from './sensor-table'
import { SensorSummary } from './sensor-summary'
import {
  MODE_LABELS,
  POLICY_LABELS,
  PROTOCOL_LABELS,
  ROLE_LABELS,
  SensorFacetPanel,
  VERSION_LABELS,
} from './sensor-facet-panel'
import { dispatchTools } from '../lib/capabilities'
import {
  useAllSensors,
  useTenantSensorStats,
  useDeleteSensor,
  useBulkDeleteSensors,
  useActivateSensor,
  useDeactivateSensor,
  useRevokeSensor,
  invalidateSensorsCache,
} from '@/lib/api/sensor-hooks'
import { useScanZones } from '@/lib/api/scan-zone-hooks'
import { useSensorIdentityPolicy } from '@/lib/api/sensor-pairing-hooks'
import type {
  Sensor,
  SensorDisplayState,
  SensorRole,
  SensorState,
  SensorVersionStatus,
} from '@/lib/api/sensor-types'
import { Tabs, TabsCount, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { PlatformScanningCard } from '@/features/platform'
import { FilterSheet, FromLink, PageHeader, PageStack, usePhoneSelectMode } from '@/features/shared'
import { isContextId } from '@/lib/context-link'
import { useOpenForm } from '@/hooks/use-open-form'
import type { DataTableBulk } from '@/features/shared/components/data-table/data-table-selection'
import { FilterChipsRow } from '@/features/shared/components/filter-chips-row'
import { ListSettle, SettleSignal } from '@/features/shared/components/settle-group'
import { NoAccessState } from '@/features/shared/components/no-access-state'
import { RemovableFilterChip } from '@/features/shared/components/removable-filter-chip'
import { AddFilterPanel } from '@/features/shared/components/add-filter-panel'
import { useModuleEnabled } from '@/features/integrations/api/use-tenant-modules'
import { CIPipelinesHint } from '@/features/ci-runners/components/ci-pipelines-hint'
import { EnrollmentTokensPanel } from './enrollment-tokens-panel'
import { SensorsEmptyState } from './sensors-empty-state'
import { RemoveSensorProgram, useSensorDeleteConsequences } from './sensor-delete-details'

import {
  DEFAULT_FLEET_THRESHOLDS,
  stateLabel,
  SENSOR_STATES,
  stateTakesJobs,
  sensorState,
  type FleetThresholds,
} from '../lib/sensor-state'
import { normalizeSensorVersion, sensorSdkStatus, sensorSdkVersion } from '../lib/sensor-version'
import {
  activeFilterCount,
  EMPTY_FLEET_FILTERS,
  filterSensors,
  groupSensors,
  summarizeFleet,
  type FleetFilters,
  type FleetGroupBy,
  type ReleaseChannel,
  type SensorModeFilter,
  type SensorProtocolFilter,
  SENSOR_POLICY_FILTERS,
  type SensorPolicyFilter,
  versionStatusIn,
} from '../lib/fleet'
import { displayOf, listSummary, sortForList } from '../lib/display-state'
import { formatTime } from '@/lib/app-locale'

const sensorId = (s: Sensor) => s.id

interface SensorsSectionProps {
  /** Page title; the section renders the page header. */
  title?: string
}

const ROLES: SensorRole[] = ['scanner', 'collector']
const VERSION_STATUSES: SensorVersionStatus[] = [
  'latest',
  'update_available',
  'unsupported',
  'unknown',
]
const MODES: SensorModeFilter[] = ['daemon', 'ci']

const PROTOCOLS: SensorProtocolFilter[] = ['v2', 'v1', 'unknown']
const GROUP_LABELS: Record<Exclude<FleetGroupBy, 'none'>, string> = {
  zone: 'sensors.list.groupBy.zone',
  role: 'sensors.list.groupBy.role',
  version: 'sensors.list.groupBy.version',
}

/** Old single-value links (?status=, ?tab=scanners, ?mode=collector) keep working. */
function legacyStates(status: string): SensorState[] {
  switch (status) {
    case '':
    case 'all':
      return []
    case 'online':
      return ['online', 'degraded', 'late']
    case 'offline':
      return ['stale', 'offline', 'never_connected']
    case 'error':
      return ['degraded']
    default:
      return (SENSOR_STATES as string[]).includes(status) ? [status as SensorState] : []
  }
}

/** The status filter's values; `act` is what a person must act on. */
type HealthFilter = 'act' | SensorDisplayState
const HEALTH_FILTERS: HealthFilter[] = [
  'act',
  'working',
  'needs_attention',
  'offline',
  'paused',
  'connecting',
  'removed',
]
const NO_ZONE = 'none'

function matchesHealth(health: HealthFilter, state: SensorDisplayState): boolean {
  if (health === 'act') return state === 'offline' || state === 'needs_attention'
  return state === health
}

export function SensorsSection({ title: titleProp }: SensorsSectionProps) {
  // Dialog states
  const [addDialogOpen, setAddDialogOpen] = useState(false)
  const [pairDialogOpen, setPairDialogOpen] = useState(false)
  const [editDialogOpen, setEditDialogOpen] = useState(false)
  const [regenerateKeyDialogOpen, setRegenerateKeyDialogOpen] = useState(false)
  const [deleteDialogOpen, setDeleteDialogOpen] = useState(false)
  const [bulkDeleteDialogOpen, setBulkDeleteDialogOpen] = useState(false)
  const [bulkDisableDialogOpen, setBulkDisableDialogOpen] = useState(false)
  const [isBulkDisabling, setIsBulkDisabling] = useState(false)
  const [revokeDialogOpen, setRevokeDialogOpen] = useState(false)
  // The sensor waiting for a disable confirmation.
  const [pendingDisable, setPendingDisable] = useState<Sensor | null>(null)
  const { t } = useTranslation()
  const deleteConsequences = useSensorDeleteConsequences()
  const bulkDeleteConsequences = useSensorDeleteConsequences(true)
  const title = titleProp ?? t('sensors.list.title')
  const [detailSheetOpen, setDetailSheetOpen] = useState(false)
  const [filterSheetOpen, setFilterSheetOpen] = useState(false)
  const [zoneCreateOpen, setZoneCreateOpen] = useState(false)
  // The first sensor is installed from the empty page: "Install with an API
  // key" opens the flow in place, and it stays on screen after the sensor
  // exists (the key, the wait, the tool review) until the admin finishes it,
  // instead of swapping in the table.
  const [inlineInstall, setInlineInstall] = useState(false)

  // Selected sensor for dialogs. The drawer follows the live list (and re-reads
  // GET /sensors/{id}), so it never shows a snapshot from when it was opened.
  const [selectedSensorSnapshot, setSelectedSensor] = useState<Sensor | null>(null)

  // Filters, search and grouping live in the URL so a view can be shared.
  const [tabParam, setTabParam] = useUrlFilter('tab', '')
  const [searchQuery, setSearchQuery] = useUrlFilter('q', '')
  const [roleParam, setRoleParam] = useUrlFilterList('role')
  const [stateParam, setStateParam] = useUrlFilterList('state')
  const [versionParam, setVersionParam] = useUrlFilterList('version')
  // The run-style facet; legacy links carried it (and the collector tab) in
  // ?mode=. CI pipelines are not sensors: /sensors?mode=runner redirects to
  // CI/CD (legacy-routes.ts), and ?mode=all|daemon just open this list.
  const [execParam, setExecParam] = useUrlFilterList('exec')
  const [modeParam, setModeParam] = useUrlFilterList('mode')
  const [protocolParam, setProtocolParam] = useUrlFilterList('protocol')
  const [policyParam, setPolicyParam] = useUrlFilterList('policy')
  // The same name and values as the API's GET /sensors?sdk_version= filter.
  const [sdkVersionParam, setSdkVersionParam] = useUrlFilterList('sdk_version')
  const [attentionParam, setAttentionParam] = useUrlFilter('attention', '')
  // Sensors to review for removal (never connected for a day, offline for a week).
  const [cleanupParam, setCleanupParam] = useUrlFilter('cleanup', '')
  const [groupParam, setGroupParam] = useUrlFilter('group', '')
  const [healthParam, setHealthParam] = useUrlFilter('health', '')
  const [zoneParam, setZoneParam] = useUrlFilter('zone', '')
  const health = (HEALTH_FILTERS as string[]).includes(healthParam)
    ? (healthParam as HealthFilter)
    : ''
  // Pre-redesign links: ?status=online, ?tab=scanners|collectors, ?mode=collector.
  const [legacyStatus, setLegacyStatus] = useUrlFilter('status', '')

  const canReadZones = useHasPermission(Permission.ScanZonesRead)
  const canWriteSensors = useHasPermission(Permission.SensorsWrite)
  const canDeleteSensors = useHasPermission(Permission.SensorsDelete)
  const canReadSensors = useHasPermission(Permission.SensorsRead)
  const canPairSensors = useHasPermission(Permission.SensorsPair)
  // RFC-052 D-4: an organization that requires key-bound identity cannot
  // create a sensor with an API key (the API answers 403), so the key-based
  // install flow gives way to pairing there.
  const { data: identityPolicy } = useSensorIdentityPolicy()
  const bearerKeysAllowed = identityPolicy?.bearer_keys_allowed !== false
  const canInstallWithKey = canWriteSensors && bearerKeysAllowed
  const zonesTab = tabParam === 'zones' && canReadZones
  // Organization enrollment tokens (unattended installs) and the sensors
  // waiting for approval.
  const tokensTab = tabParam === 'tokens' && canReadSensors
  // Results held for review (RFC-040 §5.3): sensors:write, like the API.
  const canReviewHeld = useHasPermission(Permission.SensorsWrite)
  const heldTab = tabParam === 'held' && canReviewHeld
  const heldCount = useHeldResultCount(canReviewHeld)
  // CI pipelines have their own page; this page only links there.
  const scansEnabled = useModuleEnabled('scans')
  const canReadCI = useHasPermission(Permission.CIRead) && scansEnabled

  const filters = useMemo<FleetFilters>(() => {
    const roles = roleParam.filter((r): r is SensorRole => (ROLES as string[]).includes(r))
    if (roles.length === 0 && tabParam === 'scanners') roles.push('scanner')
    if (roles.length === 0 && (tabParam === 'collectors' || modeParam.includes('collector'))) {
      roles.push('collector')
    }
    const states = stateParam.filter((s): s is SensorState =>
      (SENSOR_STATES as string[]).includes(s)
    )
    const modes = [...execParam, ...modeParam.filter((m) => m === 'ci' || m === 'standalone')]
      .map((m) => (m === 'standalone' ? 'ci' : m))
      .filter((m): m is SensorModeFilter => (MODES as string[]).includes(m))
    return {
      q: searchQuery,
      roles,
      states: states.length ? states : legacyStates(legacyStatus),
      versions: versionParam.filter((v): v is SensorVersionStatus =>
        (VERSION_STATUSES as string[]).includes(v)
      ),
      modes,
      protocols: protocolParam.filter((p): p is SensorProtocolFilter =>
        (PROTOCOLS as string[]).includes(p)
      ),
      policies: policyParam.filter((p): p is SensorPolicyFilter =>
        (SENSOR_POLICY_FILTERS as string[]).includes(p)
      ),
      sdkVersions: sdkVersionParam.filter(Boolean),
      attention: attentionParam === '1',
      cleanup: cleanupParam === '1',
    }
  }, [
    cleanupParam,
    protocolParam,
    policyParam,
    sdkVersionParam,
    roleParam,
    stateParam,
    versionParam,
    execParam,
    modeParam,
    attentionParam,
    searchQuery,
    tabParam,
    legacyStatus,
  ])

  // Writing any facet drops the legacy single-value params it replaces.
  const clearLegacy = useCallback(() => {
    if (legacyStatus) setLegacyStatus('')
    if (tabParam === 'scanners' || tabParam === 'collectors') setTabParam('')
    // A legacy ?mode=ci|standalone|collector becomes the facet it stood for.
    if (modeParam.length) setModeParam([])
  }, [legacyStatus, setLegacyStatus, tabParam, setTabParam, modeParam, setModeParam])

  const setFilters = useCallback(
    (next: FleetFilters) => {
      clearLegacy()
      setRoleParam(next.roles)
      setStateParam(next.states)
      setVersionParam(next.versions)
      setExecParam(next.modes)
      setProtocolParam(next.protocols)
      setPolicyParam(next.policies)
      setSdkVersionParam(next.sdkVersions)
      setAttentionParam(next.attention ? '1' : '')
      setCleanupParam(next.cleanup ? '1' : '')
    },
    [
      clearLegacy,
      setRoleParam,
      setStateParam,
      setVersionParam,
      setExecParam,
      setProtocolParam,
      setPolicyParam,
      setSdkVersionParam,
      setAttentionParam,
      setCleanupParam,
    ]
  )

  // Row selection (owned by the table; mirrored here for the bulk-action bar)
  const [selectedIds, setSelectedIds] = useState<string[]>([])
  const [selectionEpoch, setSelectionEpoch] = useState(0)
  const clearSelection = useCallback(() => setSelectionEpoch((n) => n + 1), [])

  // The clock the state ladder and "4s ago" read (ticks every 5s).
  const now = useNow()

  // API data: the whole fleet (every page), refreshed every 15s.
  const { data: sensorsData, error, isLoading, mutate } = useAllSensors()
  const sensors: Sensor[] = useMemo(() => sensorsData?.items ?? [], [sensorsData?.items])
  // The names behind the selected ids on screen, for the bulk delete sample.
  const selectedNames = useMemo(() => {
    const picked = new Set(selectedIds)
    return sensors.filter((s) => picked.has(s.id)).map((s) => s.name)
  }, [sensors, selectedIds])
  // The selected sensors Disable applies to (only active ones can be disabled).
  const selectedActive = useMemo(() => {
    const picked = new Set(selectedIds)
    return sensors.filter((s) => picked.has(s.id) && s.status === 'active')
  }, [sensors, selectedIds])
  const [updatedAt, setUpdatedAt] = useState<number | null>(null)
  useEffect(() => {
    if (sensorsData) setUpdatedAt(Date.now())
  }, [sensorsData])

  const selectedSensor = useMemo(
    () =>
      selectedSensorSnapshot
        ? (sensors.find((s) => s.id === selectedSensorSnapshot.id) ?? selectedSensorSnapshot)
        : null,
    [sensors, selectedSensorSnapshot]
  )

  // Ladder thresholds and the release channel the API uses: the stats come
  // with the fleet poll; an API without poll mode is asked separately.
  const { data: polledStats } = useTenantSensorStats(undefined, !isLoading && !sensorsData?.stats)
  const tenantSensorStats = sensorsData?.stats ?? polledStats
  const thresholds = useMemo<FleetThresholds>(
    () => ({
      onlineWindowSeconds:
        tenantSensorStats?.online_window_seconds ?? DEFAULT_FLEET_THRESHOLDS.onlineWindowSeconds,
      offlineAfterSeconds:
        tenantSensorStats?.offline_after_seconds ?? DEFAULT_FLEET_THRESHOLDS.offlineAfterSeconds,
    }),
    [tenantSensorStats?.online_window_seconds, tenantSensorStats?.offline_after_seconds]
  )
  const channel = useMemo<ReleaseChannel>(
    () => ({
      products: tenantSensorStats?.products ?? [],
      sdkLatest: normalizeSensorVersion(tenantSensorStats?.sdk_latest_version),
      sdkAdvisories: tenantSensorStats?.sdk_advisories ?? [],
    }),
    [
      tenantSensorStats?.products,
      tenantSensorStats?.sdk_latest_version,
      tenantSensorStats?.sdk_advisories,
    ]
  )

  // Zones, for grouping and the coverage metric.
  const { data: zonesData, error: zonesError } = useScanZones(canReadZones)
  const zones = useMemo(() => zonesData?.data ?? [], [zonesData?.data])
  // The sentence above the list speaks about zones: unknown until they answer.
  const zonesPending = canReadZones && !zonesData && !zonesError

  // Mutations. Each takes the target sensor's id when triggered: the row
  // handlers below select a sensor and trigger in the same call, so a hook
  // bound to `selectedSensor` would act on the previously selected one.
  const { trigger: deleteSensorTrigger, isMutating: isDeleting } = useDeleteSensor()
  const { trigger: bulkDeleteSensorsTrigger, isMutating: isBulkDeleting } = useBulkDeleteSensors()
  const { trigger: activateSensorTrigger } = useActivateSensor()
  const { trigger: deactivateSensorTrigger, isMutating: isDisabling } = useDeactivateSensor()
  const { trigger: revokeSensorTrigger } = useRevokeSensor()

  // The tenant's own sensors: the API never lists a platform sensor.
  const scopedSensors = sensors

  const summary = useMemo(
    () => summarizeFleet(scopedSensors, now, thresholds, channel, zones),
    [scopedSensors, now, thresholds, channel, zones]
  )

  // A zone link to a zone that is gone filters nothing.
  const zone = zoneParam === NO_ZONE || zones.some((z) => z.id === zoneParam) ? zoneParam : ''
  const inZone = useCallback(
    (id: string, value: string) =>
      value === NO_ZONE
        ? !zones.some((z) => z.sensor_ids.includes(id))
        : !!zones.find((z) => z.id === value)?.sensor_ids.includes(id),
    [zones]
  )
  const filteredSensors = useMemo(
    () =>
      sortForList(
        filterSensors(scopedSensors, filters, now, thresholds, channel).filter(
          (s) =>
            (!health || matchesHealth(health, displayOf(s, now, thresholds).state)) &&
            (!zone || inZone(s.id, zone))
        ),
        now,
        thresholds
      ),
    [scopedSensors, filters, health, zone, inZone, now, thresholds, channel]
  )

  const groupBy: FleetGroupBy =
    groupParam === 'role' || groupParam === 'version' || (groupParam === 'zone' && zones.length)
      ? (groupParam as FleetGroupBy)
      : 'none'

  const groups = useMemo(
    () => groupSensors(filteredSensors, groupBy, zones, t),
    [filteredSensors, groupBy, zones, t]
  )
  const rowGroups = useMemo(() => {
    if (groupBy === 'none') return undefined
    const keyOf = new Map<string, string>()
    for (const g of groups) for (const s of g.sensors) keyOf.set(s.id, g.key)
    const byKey = new Map(groups.map((g) => [g.key, g]))
    return {
      getKey: (s: Sensor) => keyOf.get(s.id) ?? '',
      order: groups.map((g) => g.key),
      renderHeader: (key: string, rows: Sensor[]) => {
        const g = byKey.get(key)
        if (!g) return null
        const online = rows.filter((s) => stateTakesJobs(sensorState(s, now, thresholds))).length
        const zoneGap = g.zone && online === 0
        return (
          <span className="flex flex-wrap items-center gap-x-1.5">
            <span className="font-medium text-foreground">{g.label}</span>
            {g.zone && g.zone.ranges.length > 0 && (
              <span className="font-mono">{g.zone.ranges.slice(0, 2).join(', ')}</span>
            )}
            <span>
              {t(
                rows.length === 1 ? 'sensors.list.count.one' : 'sensors.list.count.other',
                undefined,
                {
                  count: rows.length,
                }
              )}
            </span>
            {zoneGap ? (
              <span className="text-destructive">{t('sensors.list.zoneGap')}</span>
            ) : (
              <span>{t('sensors.list.onlineCount', undefined, { count: online })}</span>
            )}
            {key === '__none__' && groupBy === 'zone' && (
              <span>{t('sensors.list.noZoneHint')}</span>
            )}
          </span>
        )
      },
    }
  }, [groupBy, groups, now, thresholds, t])

  const roleCount = scopedSensors.length

  // Handlers
  const handleRefresh = useCallback(async () => {
    await invalidateSensorsCache()
  }, [])

  const handleViewSensor = useCallback((sensor: Sensor) => {
    setSelectedSensor(sensor)
    setDetailSheetOpen(true)
  }, [])

  // A link to one sensor (`?sensor=<id>`, a "From: <sensor>" link) opens its
  // drawer once the list has it; closing the drawer drops the param. An id
  // that is not one of the listed sensors opens nothing.
  const [sensorParam, setSensorParam] = useUrlFilter('sensor', '')
  useEffect(() => {
    if (!isContextId(sensorParam)) return
    const linked = sensors.find((s) => s.id === sensorParam)
    if (linked) handleViewSensor(linked)
  }, [sensorParam, sensors, handleViewSensor])
  const onDetailOpenChange = useCallback(
    (next: boolean) => {
      setDetailSheetOpen(next)
      if (!next && sensorParam) setSensorParam('')
    },
    [sensorParam, setSensorParam]
  )

  // "Add scan zone" from a fix link (`?new=zone`): the zones tab with the form open.
  const canWriteZones = useHasPermission(Permission.ScanZonesWrite)
  const openZoneForm = useCallback(() => {
    setTabParam('zones')
    setZoneCreateOpen(true)
  }, [setTabParam])
  useOpenForm('zone', canReadZones && canWriteZones, openZoneForm)

  const handleEditSensor = useCallback((sensor: Sensor) => {
    setSelectedSensor(sensor)
    setDetailSheetOpen(false)
    setEditDialogOpen(true)
  }, [])

  const handleRegenerateKey = useCallback((sensor: Sensor) => {
    setSelectedSensor(sensor)
    setDetailSheetOpen(false)
    setRegenerateKeyDialogOpen(true)
  }, [])

  const handleDeleteClick = useCallback((sensor: Sensor) => {
    setSelectedSensor(sensor)
    setDetailSheetOpen(false)
    setDeleteDialogOpen(true)
  }, [])

  const handleDeleteConfirm = useCallback(async () => {
    if (!selectedSensor) return
    try {
      await deleteSensorTrigger(selectedSensor.id)
      toast.success(t('sensors.list.toast.deleted', undefined, { name: selectedSensor.name }))
      await invalidateSensorsCache()
      setDeleteDialogOpen(false)
      setSelectedSensor(null)
    } catch (err) {
      toast.error(getErrorMessage(err, t('sensors.list.toast.deleteFailed')))
    }
  }, [selectedSensor, deleteSensorTrigger, t])

  const handleBulkDeleteConfirm = useCallback(async () => {
    if (selectedIds.length === 0) return

    try {
      const results = await bulkDeleteSensorsTrigger(selectedIds)
      const successCount = results?.filter((r) => r.success).length || 0
      const failCount = results?.filter((r) => !r.success).length || 0

      if (failCount === 0) {
        toast.success(t('sensors.list.toast.bulkDeleted', undefined, { count: successCount }))
      } else if (successCount > 0) {
        toast.warning(
          t('sensors.list.toast.bulkPartial', undefined, {
            success: successCount,
            failed: failCount,
          })
        )
      } else {
        toast.error(t('sensors.list.toast.bulkDeleteFailed'))
      }

      await invalidateSensorsCache()
      setBulkDeleteDialogOpen(false)
      clearSelection()
    } catch (err) {
      toast.error(getErrorMessage(err, t('sensors.list.toast.bulkDeleteFailed')))
    }
  }, [selectedIds, bulkDeleteSensorsTrigger, clearSelection, t])

  const handleBulkDisableConfirm = useCallback(async () => {
    if (selectedActive.length === 0) return
    setIsBulkDisabling(true)
    let ok = 0
    let failed = 0
    // One at a time, as bulk delete does: a fleet is small and each write is audited.
    for (const s of selectedActive) {
      try {
        await deactivateSensorTrigger(s.id)
        ok++
      } catch {
        failed++
      }
    }
    setIsBulkDisabling(false)
    if (failed === 0) {
      toast.success(t('sensors.list.toast.bulkDisabled', undefined, { count: ok }))
    } else if (ok > 0) {
      toast.warning(t('sensors.list.toast.bulkDisablePartial', undefined, { success: ok, failed }))
    } else {
      toast.error(t('sensors.list.toast.disableFailed'))
    }
    await invalidateSensorsCache()
    setBulkDisableDialogOpen(false)
    clearSelection()
  }, [selectedActive, deactivateSensorTrigger, clearSelection, t])

  const handleActivateSensor = useCallback(
    async (sensor: Sensor) => {
      setSelectedSensor(sensor)
      try {
        const updatedSensor = await activateSensorTrigger(sensor.id)
        toast.success(t('sensors.list.toast.enabled', undefined, { name: sensor.name }))
        await invalidateSensorsCache()
        if (updatedSensor) setSelectedSensor(updatedSensor)
      } catch (err) {
        toast.error(getErrorMessage(err, t('sensors.list.toast.enableFailed')))
      }
    },
    [activateSensorTrigger, t]
  )

  const handleDeactivateSensor = useCallback(
    async (sensor: Sensor) => {
      setSelectedSensor(sensor)
      try {
        const updatedSensor = await deactivateSensorTrigger(sensor.id)
        toast.success(t('sensors.list.toast.disabled', undefined, { name: sensor.name }))
        setPendingDisable(null)
        await invalidateSensorsCache()
        if (updatedSensor) setSelectedSensor(updatedSensor)
      } catch (err) {
        toast.error(getErrorMessage(err, t('sensors.list.toast.disableFailed')))
      }
    },
    [deactivateSensorTrigger, t]
  )

  const requestDeactivateSensor = useCallback((sensor: Sensor) => {
    setDetailSheetOpen(false)
    setPendingDisable(sensor)
  }, [])

  const handleRevokeSensor = useCallback((sensor: Sensor) => {
    setSelectedSensor(sensor)
    setDetailSheetOpen(false)
    setRevokeDialogOpen(true)
  }, [])

  const [isRevoking, setIsRevoking] = useState(false)

  const handleRevokeConfirm = useCallback(async () => {
    if (!selectedSensor) return
    setIsRevoking(true)
    try {
      const updatedSensor = await revokeSensorTrigger(selectedSensor.id)
      toast.success(t('sensors.list.toast.revoked', undefined, { name: selectedSensor.name }))
      await invalidateSensorsCache()
      setRevokeDialogOpen(false)
      if (updatedSensor) setSelectedSensor(updatedSensor)
    } catch (err) {
      toast.error(getErrorMessage(err, t('sensors.list.toast.revokeFailed')))
    } finally {
      setIsRevoking(false)
    }
  }, [selectedSensor, revokeSensorTrigger, t])

  const handleExport = useCallback(() => {
    exportToCsv(
      filteredSensors,
      [
        { header: t('sensors.list.csv.name'), accessor: (s) => s.name },
        {
          header: t('sensors.list.csv.status'),
          accessor: (s) => stateLabel(sensorState(s, now, thresholds), t),
        },
        { header: t('sensors.list.csv.type'), accessor: (s) => s.type },
        { header: t('sensors.list.csv.mode'), accessor: (s) => s.execution_mode },
        {
          header: t('sensors.list.csv.version'),
          accessor: (s) => normalizeSensorVersion(s.version) ?? '',
        },
        {
          header: t('sensors.list.csv.versionStatus'),
          accessor: (s) => versionStatusIn(s, channel),
        },
        { header: t('sensors.list.csv.sdk'), accessor: (s) => s.sdk_name ?? '' },
        { header: t('sensors.list.csv.sdkVersion'), accessor: (s) => sensorSdkVersion(s) ?? '' },
        { header: t('sensors.list.csv.sdkStatus'), accessor: (s) => sensorSdkStatus(s) },
        { header: t('sensors.list.csv.hostname'), accessor: (s) => s.hostname ?? '' },
        { header: t('sensors.list.csv.ip'), accessor: (s) => s.ip_address ?? '' },
        { header: t('sensors.list.csv.currentJobs'), accessor: (s) => s.current_jobs ?? 0 },
        { header: t('sensors.list.csv.maxJobs'), accessor: (s) => s.max_concurrent_jobs },
        { header: t('sensors.list.csv.outbox'), accessor: (s) => s.outbox?.pending_count ?? '' },
        { header: t('sensors.list.csv.keyExpires'), accessor: (s) => s.key_expires_at ?? '' },
        { header: t('sensors.list.csv.tools'), accessor: (s) => dispatchTools(s).join(' ') },
        { header: t('sensors.list.csv.lastHeartbeat'), accessor: (s) => s.last_seen_at ?? '' },
        { header: t('sensors.list.csv.scans'), accessor: (s) => s.total_scans },
        { header: t('sensors.list.csv.findings'), accessor: (s) => s.total_findings },
      ],
      'sensors',
      t
    )
  }, [filteredSensors, now, thresholds, channel, t])

  const updatesActive =
    filters.versions.length === 2 &&
    filters.versions.includes('update_available') &&
    filters.versions.includes('unsupported')
  const toggleUpdates = () =>
    setFilters({
      ...filters,
      versions: updatesActive ? [] : ['update_available', 'unsupported'],
    })

  const filterCount = activeFilterCount(filters)
  const facetPanel = (
    <SensorFacetPanel
      filters={filters}
      onChange={setFilters}
      activeCount={filterCount}
      hasChannel={(channel.products?.length ?? 0) > 0}
      hasProtocolInfo={summary.hasProtocolInfo}
      hasOneShot={scopedSensors.some((s) => s.execution_mode === 'standalone')}
      sdkVersions={tenantSensorStats?.by_sdk_version}
      cleanupCount={summary.cleanup}
    />
  )

  const search = {
    value: searchQuery,
    onChange: setSearchQuery,
    placeholder: t('sensors.list.search.placeholder'),
    label: t('sensors.list.search.label'),
  }

  // The active filters as chips ("Field: values"), one per facet, each
  // removable on its own.
  const listed = (values: string[]) => values.join(', ')
  const chipList: { key: string; text: string; clear: () => void }[] = [
    ...(filters.attention
      ? [
          {
            key: 'attention',
            text: t('sensors.facets.attention'),
            clear: () => setFilters({ ...filters, attention: false }),
          },
        ]
      : []),
    ...(filters.cleanup
      ? [
          {
            key: 'cleanup',
            text: t('sensors.filters.cleanup'),
            clear: () => setFilters({ ...filters, cleanup: false }),
          },
        ]
      : []),
    ...(filters.states.length
      ? [
          {
            key: 'state',
            text: t('sensors.list.chip.value', '{field}: {value}', {
              field: t('sensors.filters.exactState'),
              value: listed(filters.states.map((st) => stateLabel(st, t))),
            }),
            clear: () => setFilters({ ...filters, states: [] }),
          },
        ]
      : []),
    ...(filters.roles.length
      ? [
          {
            key: 'role',
            text: t('sensors.list.chip.value', '{field}: {value}', {
              field: t('sensors.facets.roleTitle'),
              value: listed(filters.roles.map((r) => t(ROLE_LABELS[r]))),
            }),
            clear: () => setFilters({ ...filters, roles: [] }),
          },
        ]
      : []),
    ...(filters.versions.length
      ? [
          {
            key: 'version',
            text: t('sensors.list.chip.value', '{field}: {value}', {
              field: t('sensors.facets.versionTitle'),
              value: listed(filters.versions.map((v) => t(VERSION_LABELS[v]))),
            }),
            clear: () => setFilters({ ...filters, versions: [] }),
          },
        ]
      : []),
    ...(filters.protocols.length
      ? [
          {
            key: 'protocol',
            text: t('sensors.list.chip.value', '{field}: {value}', {
              field: t('sensors.facets.protocolTitle'),
              value: listed(filters.protocols.map((p) => t(PROTOCOL_LABELS[p]))),
            }),
            clear: () => setFilters({ ...filters, protocols: [] }),
          },
        ]
      : []),
    ...(filters.sdkVersions.length
      ? [
          {
            key: 'sdk_version',
            text: t('sensors.list.chip.value', '{field}: {value}', {
              field: t('sensors.filters.sdkVersion', 'SDK version'),
              value: listed(
                filters.sdkVersions.map((v) =>
                  v === 'unknown' ? t('sensors.filters.sdkUnknown', 'Not reported') : v
                )
              ),
            }),
            clear: () => setFilters({ ...filters, sdkVersions: [] }),
          },
        ]
      : []),
    ...(filters.policies.length
      ? [
          {
            key: 'policy',
            text: t('sensors.list.chip.value', '{field}: {value}', {
              field: t('sensors.facets.policyTitle'),
              value: listed(filters.policies.map((p) => t(POLICY_LABELS[p]))),
            }),
            clear: () => setFilters({ ...filters, policies: [] }),
          },
        ]
      : []),
    ...(filters.modes.length
      ? [
          {
            key: 'exec',
            text: t('sensors.list.chip.value', '{field}: {value}', {
              field: t('sensors.facets.modeTitle'),
              value: listed(filters.modes.map((m) => t(MODE_LABELS[m]))),
            }),
            clear: () => setFilters({ ...filters, modes: [] }),
          },
        ]
      : []),
  ]
  const clearFacets = () => setFilters({ ...EMPTY_FLEET_FILTERS, q: filters.q })
  const clearPickers = () => {
    if (healthParam) setHealthParam('')
    if (zoneParam) setZoneParam('')
  }
  /** Everything that narrows the list: the facets and the search text. */
  const clearFilters = () => {
    clearFacets()
    clearPickers()
    setSearchQuery('')
  }
  const chipsRow =
    chipList.length > 0 ? (
      <FilterChipsRow
        data-testid="sensors-filter-chips"
        label={t('common.filterChips.label', 'Active filters')}
        chips={chipList.map((c) => (
          <RemovableFilterChip
            key={c.key}
            text={c.text}
            onRemove={c.clear}
            removeLabel={t('sensors.list.chip.remove', 'Remove filter {filter}', {
              filter: c.text,
            })}
          />
        ))}
        onClearAll={chipList.length > 1 ? clearFacets : undefined}
      />
    ) : undefined

  // Status and Zone stay in view; every other facet is under "More filters".
  // On a phone the two pickers move into the filter sheet (FilterSheet).
  const healthCounts = new Map<HealthFilter, number>()
  for (const s of scopedSensors) {
    const state = displayOf(s, now, thresholds).state
    for (const value of HEALTH_FILTERS) {
      if (matchesHealth(value, state)) healthCounts.set(value, (healthCounts.get(value) ?? 0) + 1)
    }
  }
  const healthOptions = HEALTH_FILTERS.filter(
    // Rare states show only while a sensor is in them.
    (value) =>
      (value !== 'connecting' && value !== 'removed') || healthCounts.get(value) || health === value
  ).map((value) => ({
    value,
    label: value === 'act' ? t('sensors.filters.healthAct') : t(`sensors.display.${value}`),
    count: sensorsData ? (healthCounts.get(value) ?? 0) : undefined,
  }))
  const zoneOptions = [
    ...[...zones]
      .sort((a, b) => a.name.localeCompare(b.name))
      .map((z) => ({ value: z.id, label: z.name, count: z.sensor_ids.length })),
    { value: NO_ZONE, label: t('sensors.table.col.noZone') },
  ]
  const toolbarStart = (
    <>
      <FilterSelect<HealthFilter>
        label={t('sensors.filters.health')}
        value={health}
        options={healthOptions}
        allCount={sensorsData ? scopedSensors.length : undefined}
        onChange={(v) => setHealthParam(v)}
        help={t('sensors.filters.healthHelp')}
      />
      {zones.length > 0 && (
        <FilterSelect<string>
          label={t('sensors.filters.zone')}
          value={zone}
          options={zoneOptions}
          onChange={(v) => setZoneParam(v)}
        />
      )}
      <AddFilterPanel title={t('sensors.filters.more')}>{facetPanel}</AddFilterPanel>
    </>
  )

  // The bulk bar: Disable direct, Delete under More. Each shows only with its
  // permission (the API checks again); with neither there is no checkbox
  // column. Both open the page's own confirmation.
  const sensorsBulk: DataTableBulk<Sensor> | undefined =
    canWriteSensors || canDeleteSensors
      ? {
          rowLabel: (s) => s.name,
          checkboxLabel: (s) =>
            t('sensors.table.selectNamed', 'Select sensor {name}', { name: s.name }),
          noun: (count) => t('sensors.list.selected', 'sensors selected', { count }),
          actions: canWriteSensors ? (
            <Button
              variant="ghost"
              size="sm"
              disabled={selectedActive.length === 0}
              onClick={() => setBulkDisableDialogOpen(true)}
            >
              <PowerOff aria-hidden />
              {t('confirm.disable', 'Disable')}
            </Button>
          ) : null,
          more: canDeleteSensors
            ? [
                {
                  id: 'delete',
                  label: t('confirm.delete', 'Delete'),
                  icon: Trash2,
                  destructive: true,
                  onSelect: () => setBulkDeleteDialogOpen(true),
                },
              ]
            : [],
          onSelectionChange: (selection) =>
            setSelectedIds(selection?.kind === 'ids' ? selection.rows.map((s) => s.id) : []),
        }
      : undefined

  // The same decision the table makes for its cards (under 768 px).
  const isPhone = useIsMobile()
  const phoneSelect = usePhoneSelectMode(isPhone && !!sensorsBulk)

  // The fleet re-reads itself every 15 s. Rows under the pointer keep their
  // places through a re-read; a new filter, search or grouping (the view
  // key) shows its rows at once.
  const viewKey = JSON.stringify([filters, groupBy, health, zone])
  const heldRows = useHeldRows(filteredSensors, sensorId, viewKey)

  const fleetEmpty = inlineInstall || (!isLoading && !error && scopedSensors.length === 0)
  const noAccess = accessStateOf(error) === 'no_access'
  const pickerCount = (health ? 1 : 0) + (zone ? 1 : 0)
  const narrowed = filterCount > 0 || pickerCount > 0 || searchQuery.trim() !== ''

  // The list's own actions, in one "..." that ends the toolbar.
  const [contentRefreshOpen, setContentRefreshOpen] = useState(false)
  const canRefreshContent = canWriteSensors && contentRefreshTargets(scopedSensors).length > 0
  const groupOptions: { value: FleetGroupBy; label: string }[] = [
    { value: 'none', label: t('sensors.list.groupBy.none') },
    ...(zones.length > 0 ? [{ value: 'zone' as const, label: t(GROUP_LABELS.zone) }] : []),
    { value: 'role', label: t(GROUP_LABELS.role) },
    { value: 'version', label: t(GROUP_LABELS.version) },
  ]
  const moreItems: ActionMenuEntry[] = [
    ...(phoneSelect.item ? [phoneSelect.item] : []),
    {
      id: 'refresh',
      label: t('sensors.list.refresh', 'Refresh'),
      icon: RefreshCw,
      onSelect: () => void handleRefresh(),
    },
    ...(canRefreshContent
      ? [
          {
            id: 'content',
            label: t('sensors.contentCells.refresh'),
            icon: PackageCheck,
            onSelect: () => setContentRefreshOpen(true),
          },
        ]
      : []),
    {
      id: 'export',
      label: t('sensors.list.export'),
      icon: Download,
      disabledReason:
        filteredSensors.length === 0
          ? t('sensors.list.exportNothing', 'There are no sensors to export.')
          : undefined,
      onSelect: handleExport,
    },
    {
      kind: 'sub',
      id: 'group',
      label: t('sensors.list.groupBy.by'),
      icon: Layers,
      items: groupOptions.map((o) => ({
        id: `group-${o.value}`,
        label: o.label,
        checked: groupBy === o.value,
        onSelect: () => setGroupParam(o.value === 'none' ? '' : o.value),
      })),
    },
  ]
  const moreLabel = t('sensors.list.more')
  const moreMenu = (
    <ActionMenu
      title={moreLabel}
      label={moreLabel}
      items={moreItems}
      trigger={
        <Button variant="outline" size="icon" aria-label={moreLabel}>
          <MoreHorizontal aria-hidden />
        </Button>
      }
    />
  )

  let body: React.ReactNode
  if (fleetEmpty) {
    // No sensors yet: what a sensor is and how to add one; "Install with an
    // API key" opens the install flow here.
    body = inlineInstall ? (
      <SensorInstallFlow
        title={t('sensors.list.empty.installTitle')}
        onOpen={(s) => {
          setInlineInstall(false)
          handleViewSensor(s)
        }}
        onDone={() => setInlineInstall(false)}
      />
    ) : (
      <SensorsEmptyState
        canPair={canPairSensors}
        canInstallWithKey={canInstallWithKey}
        canReadCI={canReadCI}
        onInstall={() => setInlineInstall(true)}
        onOpenSensor={handleViewSensor}
      />
    )
  } else if (noAccess) {
    body = <NoAccessState title={t('sensors.list.subject', 'the sensors list')} />
  } else {
    body = (
      <SensorTable
        sensors={heldRows.rows}
        zones={zones}
        onViewSensor={handleViewSensor}
        onEditSensor={handleEditSensor}
        onActivateSensor={handleActivateSensor}
        onDeactivateSensor={requestDeactivateSensor}
        onDeleteSensor={handleDeleteClick}
        onRegenerateKey={handleRegenerateKey}
        onRevokeSensor={handleRevokeSensor}
        bulk={sensorsBulk}
        selectMode={phoneSelect.selectMode}
        resetSelectionKey={selectionEpoch}
        thresholds={thresholds}
        now={now}
        channel={channel}
        rowGroups={rowGroups}
        // The first read: skeleton rows under a toolbar that stays mounted.
        isLoading={isLoading && !sensorsData}
        error={error}
        onRetry={handleRefresh}
        isFiltered={narrowed}
        onClearFilters={clearFilters}
        // One filter entry per width: Add filter from 768, this button
        // (joined to the search field) on a phone, where it opens the sheet.
        filterToggle={{
          open: false,
          onToggle: () => setFilterSheetOpen(true),
          onOpenSheet: () => setFilterSheetOpen(true),
          activeCount: filterCount + pickerCount,
          controlsId: 'sensor-filters',
          label: t('sensors.list.filters'),
          sheetOnly: true,
        }}
        search={search}
        toolbarStart={toolbarStart}
        toolbarEnd={moreMenu}
        toolbarBelow={chipsRow}
      />
    )
  }

  // How many sensors run an older version: a quiet link, never a banner.
  const updates = scopedSensors.filter((s) => {
    const status = versionStatusIn(s, channel)
    return status === 'update_available' || status === 'unsupported'
  }).length
  // What is said above the list. Nothing while loading or after a failed
  // read: an unknown fleet is never "all well".
  const ready = !fleetEmpty && !!sensorsData && !error && !zonesPending
  const stale = !fleetEmpty && !!error && !!sensorsData && updatedAt !== null

  // "+" on a phone offers both ways to add: a new sensor, or a waiting one.
  const addLabel = t('sensors.onboard.add')
  const phoneAddMenu = (
    <ActionMenu
      title={addLabel}
      label={addLabel}
      items={[
        { id: 'add', label: addLabel, icon: Plus, onSelect: () => setPairDialogOpen(true) },
        {
          id: 'approve',
          label: t('sensors.list.approve'),
          icon: ShieldCheck,
          href: '/activate',
        },
      ]}
      trigger={
        <Button size="icon" aria-label={addLabel}>
          <Plus className="h-4 w-4" aria-hidden />
        </Button>
      }
    />
  )

  return (
    <PageStack>
      <FromLink />
      <PageHeader title={title}>
        {tokensTab || heldTab ? null : zonesTab ? (
          <Can permission={Permission.ScanZonesWrite}>
            <Button size="sm" onClick={() => setZoneCreateOpen(true)}>
              <Plus className="h-4 w-4" />
              {t('sensors.list.addZone')}
            </Button>
          </Can>
        ) : (
          // With no sensor yet, the empty state carries these actions.
          !fleetEmpty && (
            <>
              {isPhone && canPairSensors ? (
                phoneAddMenu
              ) : (
                <>
                  <ApproveSensorButton />
                  <AddSensorButton onClick={() => setPairDialogOpen(true)} compact />
                </>
              )}
              {canInstallWithKey && !canPairSensors && (
                <Button
                  size="sm"
                  iconOnlyBelow="md"
                  onClick={() => setAddDialogOpen(true)}
                  aria-label={t('sensors.list.install')}
                >
                  <Plus className="h-4 w-4" aria-hidden />
                  <span className="sr-only md:not-sr-only">{t('sensors.list.install')}</span>
                </Button>
              )}
            </>
          )
        )}
      </PageHeader>

      {(canReadZones || canReadSensors) && (
        <Tabs
          value={heldTab ? 'held' : tokensTab ? 'tokens' : zonesTab ? 'zones' : 'sensors'}
          onValueChange={(v) =>
            setTabParam(v === 'zones' || v === 'tokens' || v === 'held' ? v : '')
          }
        >
          <TabsList>
            <TabsTrigger value="sensors">
              {t('sensors.list.tab.sensors')}{' '}
              <TabsCount value={sensorsData ? roleCount : null} pending={isLoading} />
            </TabsTrigger>
            {canReadZones && (
              <TabsTrigger value="zones">
                {t('sensors.list.tab.zones')}{' '}
                <TabsCount
                  value={zonesData ? zones.length : null}
                  pending={!zonesData && !zonesError}
                />
              </TabsTrigger>
            )}
            {canReadSensors && (
              <TabsTrigger value="tokens">{t('sensors.list.tab.tokens')}</TabsTrigger>
            )}
            {/* Only when something is held (or the link asked for it). */}
            {canReviewHeld && (heldTab || !!heldCount) && (
              <TabsTrigger value="held">
                {t('sensors.list.tab.held')}{' '}
                <TabsCount value={heldCount ?? null} pending={heldCount === undefined} />
              </TabsTrigger>
            )}
          </TabsList>
        </Tabs>
      )}

      {heldTab ? (
        <HeldResultsPanel />
      ) : tokensTab ? (
        <EnrollmentTokensPanel />
      ) : zonesTab ? (
        <ScanZonesPanel createOpen={zoneCreateOpen} onCreateOpenChange={setZoneCreateOpen} />
      ) : (
        // One step: the sentence and the rows show once the sensors and the
        // zones have both answered (ListSettle).
        <ListSettle>
          <SettleSignal pending={(isLoading && !sensorsData) || zonesPending} />
          {ready && (
            <SensorSummary
              summary={listSummary(scopedSensors, zones, now, thresholds)}
              zones={zones.length}
              now={now}
              thresholds={thresholds}
              onOpenSensor={handleViewSensor}
              onOpenZones={canReadZones ? () => setTabParam('zones') : undefined}
              onShowAttention={() => setHealthParam('act')}
            />
          )}
          {!fleetEmpty && !!error && !sensorsData && !noAccess && (
            <p className="text-sm text-muted-foreground">{t('sensors.list.listFailed')}</p>
          )}
          {stale && (
            <p role="status" className="text-sm text-muted-foreground">
              {t('sensors.list.notRefreshed', undefined, { time: formatTime(updatedAt) })}
            </p>
          )}
          {ready && updates > 0 && (
            <div className="flex justify-end">
              <Button
                variant="link"
                size="sm"
                className="h-auto p-0"
                aria-pressed={updatesActive}
                onClick={toggleUpdates}
              >
                {t('sensors.list.updates', undefined, { count: updates })}
              </Button>
            </div>
          )}
          <div
            data-slot="sensors-list"
            data-held={heldRows.held ? 'true' : undefined}
            {...heldRows.bind}
          >
            {body}
          </div>
          {/* The platform's shared scanning, only when the organization may use it. */}
          <PlatformScanningCard />
        </ListSettle>
      )}

      <FleetContentRefreshDialog
        sensors={scopedSensors}
        open={contentRefreshOpen}
        onOpenChange={setContentRefreshOpen}
        onDone={handleRefresh}
      />

      <FilterSheet
        open={filterSheetOpen}
        onOpenChange={setFilterSheetOpen}
        title={t('sensors.list.filters')}
        resultLabel={t(
          filteredSensors.length === 1 ? 'sensors.list.show.one' : 'sensors.list.show.other',
          undefined,
          { count: filteredSensors.length }
        )}
      >
        {facetPanel}
      </FilterSheet>

      {pairDialogOpen && (
        <AddSensorDialog
          open={pairDialogOpen}
          onOpenChange={setPairDialogOpen}
          canInstallWithKey={canInstallWithKey}
          footer={<CIPipelinesHint enabled={canReadCI} />}
          onInstallWithKey={() => {
            setPairDialogOpen(false)
            setAddDialogOpen(true)
          }}
          onOpenSensor={(s) => {
            setPairDialogOpen(false)
            handleViewSensor(s)
          }}
        />
      )}

      {/* Mounted only while open: it loads tools and zones. */}
      {addDialogOpen && (
        <InstallSensorDialog
          open={addDialogOpen}
          onOpenChange={setAddDialogOpen}
          onOpen={(s) => {
            setAddDialogOpen(false)
            handleViewSensor(s)
          }}
        />
      )}

      {selectedSensor && (
        <>
          <EditSensorDialog
            open={editDialogOpen}
            onOpenChange={setEditDialogOpen}
            sensor={selectedSensor}
            onSuccess={() => void mutate()}
            onDeleted={() => setSelectedSensor(null)}
          />

          <RegenerateKeyDialog
            open={regenerateKeyDialogOpen}
            onOpenChange={setRegenerateKeyDialogOpen}
            sensor={selectedSensor}
          />

          <SensorDetailSheet
            sensor={selectedSensor}
            thresholds={thresholds}
            channel={channel}
            zones={zones}
            fleet={scopedSensors}
            open={detailSheetOpen}
            onOpenChange={onDetailOpenChange}
            onEdit={handleEditSensor}
            onRegenerateKey={handleRegenerateKey}
            onDelete={handleDeleteClick}
            onActivate={handleActivateSensor}
            onDeactivate={requestDeactivateSensor}
            onRevoke={handleRevokeSensor}
          />
        </>
      )}

      {/* Delete Confirmation: the sensor's key stops working, so type its name. */}
      <ConfirmDialog
        open={deleteDialogOpen}
        onOpenChange={setDeleteDialogOpen}
        title={t('confirm.sensor.deleteTitle', 'Delete the sensor {name}?', {
          name: selectedSensor?.name ?? '',
        })}
        desc={t('confirm.sensor.deleteDesc', 'This cannot be undone.')}
        consequences={deleteConsequences}
        confirmText={
          isDeleting ? t('confirm.deleting', 'Deleting…') : t('confirm.delete', 'Delete')
        }
        destructive
        isLoading={isDeleting}
        typeToConfirm={selectedSensor?.name}
        handleConfirm={handleDeleteConfirm}
      >
        <RemoveSensorProgram />
      </ConfirmDialog>

      {/* Bulk Delete Confirmation: type the count. */}
      <ConfirmDialog
        open={bulkDeleteDialogOpen}
        onOpenChange={setBulkDeleteDialogOpen}
        title={
          selectedIds.length === 1
            ? t('confirm.sensor.bulkDeleteTitleOne', 'Delete 1 sensor?')
            : t('confirm.sensor.bulkDeleteTitle', 'Delete {count} sensors?', {
                count: selectedIds.length,
              })
        }
        desc={t('confirm.sensor.bulkDeleteDesc', 'This cannot be undone.')}
        consequences={bulkDeleteConsequences}
        confirmText={
          isBulkDeleting
            ? t('confirm.deleting', 'Deleting…')
            : selectedIds.length === 1
              ? t('confirm.sensor.bulkDeleteBtnOne')
              : t('confirm.sensor.bulkDeleteBtn', undefined, { count: selectedIds.length })
        }
        destructive
        isLoading={isBulkDeleting}
        typeToConfirm={irreversibleTypeToConfirm(selectedNames)}
        handleConfirm={handleBulkDeleteConfirm}
      >
        <ConfirmSample names={selectedNames} total={selectedIds.length} />
        <RemoveSensorProgram many />
      </ConfirmDialog>

      {/* Bulk disable: reversible, applies to the selected active sensors. */}
      <ConfirmDialog
        open={bulkDisableDialogOpen}
        onOpenChange={setBulkDisableDialogOpen}
        destructive
        title={t('confirm.sensor.bulkDisableTitle', undefined, { count: selectedActive.length })}
        desc={t('confirm.sensor.bulkDisableDesc')}
        confirmText={t('confirm.disable', 'Disable')}
        isLoading={isBulkDisabling}
        handleConfirm={handleBulkDisableConfirm}
      >
        <ConfirmSample names={selectedActive.map((s) => s.name)} total={selectedActive.length} />
      </ConfirmDialog>

      {/* Disable: reversible, the sensor stops claiming jobs until enabled. */}
      <ConfirmDialog
        open={pendingDisable !== null}
        onOpenChange={(open) => !open && setPendingDisable(null)}
        destructive
        title={t('confirm.sensor.disableTitle', 'Disable the sensor {name}?', {
          name: pendingDisable?.name ?? '',
        })}
        desc={t(
          'confirm.sensor.disableDesc',
          'It stops claiming new jobs until you enable it again. Its key and history are kept.'
        )}
        confirmText={t('confirm.disable', 'Disable')}
        isLoading={isDisabling}
        handleConfirm={() => (pendingDisable ? handleDeactivateSensor(pendingDisable) : undefined)}
      />

      {/* Revoke Confirmation: permanent, so type the name. */}
      <ConfirmDialog
        open={revokeDialogOpen}
        onOpenChange={setRevokeDialogOpen}
        destructive
        title={t('confirm.sensor.revokeTitle', 'Revoke the sensor {name}?', {
          name: selectedSensor?.name ?? '',
        })}
        desc={t(
          'confirm.sensor.revokeDesc',
          'It loses access at once and for good: its key is revoked and it cannot be re-enabled. To use the machine again, enroll a new sensor. This cannot be undone.'
        )}
        confirmText={
          isRevoking ? (
            <>
              <Loader2 className="me-2 h-4 w-4 animate-spin" />
              {t('confirm.revoking', 'Revoking…')}
            </>
          ) : (
            t('confirm.revoke', 'Revoke')
          )
        }
        isLoading={isRevoking}
        typeToConfirm={selectedSensor?.name}
        handleConfirm={handleRevokeConfirm}
      >
        <p className="text-sm text-muted-foreground">
          {t('confirm.sensor.revokeDisableHint', 'For a temporary stop, disable it instead.')}{' '}
          <Button
            variant="link"
            size="sm"
            className="h-auto p-0"
            disabled={isRevoking}
            onClick={() => {
              setRevokeDialogOpen(false)
              if (selectedSensor) setPendingDisable(selectedSensor)
            }}
          >
            {t('confirm.sensor.disableInstead', 'Disable instead')}
          </Button>
        </p>
      </ConfirmDialog>
    </PageStack>
  )
}
