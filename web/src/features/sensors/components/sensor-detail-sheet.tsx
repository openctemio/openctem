'use client'

import { useMemo, useRef, useState } from 'react'
import { useRouter } from 'next/navigation'
import {
  AlertTriangle,
  CircleAlert,
  History,
  Info,
  KeyRound,
  Loader2,
  Ban,
  Lock,
  Pause,
  Pencil,
  Play,
  RefreshCw,
  RotateCcwKey,
  Terminal,
  Trash2,
} from 'lucide-react'

import { Badge } from '@/components/ui/badge'
import { HealthStatus } from '@/components/ui/health-status'
import type { HealthState } from '@/lib/health-colors'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { HintText } from '@/components/ui/hint-text'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import {
  DetailCallout,
  DetailChecklist,
  DetailCopyId,
  DetailDisclosure,
  DetailHeader,
  DetailSheet,
  DetailTabs,
  DetailField,
  DetailFieldGrid,
  DetailSection,
  DetailSections,
  DetailStat,
  DetailStatGrid,
  EmptyState,
  MetaItem,
  MetaLine,
  RelativeTime,
  scrollDetailBodyTo,
  type DetailCalloutTone,
  type DetailCheck,
  type DetailMenuItem,
  type DetailTab,
} from '@/features/shared'
import { useTranslation } from '@/context/i18n-provider'
import { seenByFindingsHref } from '@/features/findings/api/receipts-api'
import Link from '@/components/link'
import { useNow } from '@/hooks/use-now'
import type { ScanZone } from '@/lib/api/scan-zone-types'
import {
  useSensor,
  useSensorCommands,
  useSensorConfigReport,
  useSensorHeartbeatHistory,
  SENSOR_REFRESH_MS,
} from '@/lib/api/sensor-hooks'
import type { Sensor, SensorCommand } from '@/lib/api/sensor-types'
import { NamesHidden } from '@/features/scans/components/names-hidden'
import { sensorRoleOf } from '@/lib/api/sensor-types'
import { Permission, useHasPermission } from '@/lib/permissions'
import { sensorActions } from '../lib/sensor-actions'
import { useSensorActionPerms } from '../lib/use-sensor-action-perms'
import { redactUrlQueries } from '@/lib/redact-url'
import { cn } from '@/lib/utils'
import { useToolAvailability } from '@/lib/api/tool-hooks'
import { sensorToolExclusions } from '@/features/tools/lib/availability'

import { SensorRecentActivity } from './sensor-activity'
import type { EntityActivityHandle } from '@/features/activity/components/entity-activity'
import { requestSensorContentRefresh, SensorContentSection } from './sensor-content-section'
import { HostPressureSection } from './host-pressure-section'
import { SensorControlSection, hasHeartbeatHistory } from './sensor-control-section'
import { SensorLocalPolicySection } from './sensor-local-policy-section'
import { SENSOR_POSTURE_SECTION_ID, SensorPostureSection } from './sensor-posture'
import { SensorGrantSection } from './sensor-grant-section'
import { SensorReadinessChecklist } from './sensor-readiness'
import { SensorNetworkPathSection } from '@/features/proxy-pools'
import { SensorManifestTab } from './sensor-manifest-tab'
import { SensorToolSettingsSection } from './sensor-tool-settings'
import { SensorPositionValue } from './sensor-position-field'
import { SensorSetupTab } from './config-check-list'
import { SensorStateBadge } from './sensor-state-badge'
import { RepairSensorDialog } from './sensor-repair-dialog'
import {
  ConfigHealthTag,
  SensorPostureTag,
  distinctHostname,
  LEGACY_KEY_EXPLANATION,
  ProtocolTag,
  PROTOCOL_V1_SUNSET,
  PROTOCOL_V2_SENSOR_VERSION,
  SensorKeyCell,
  SensorSdkValue,
  SensorTag,
  SensorToolList,
  SensorVersionCell,
} from './sensor-cells'
import { sensorSdkVersion } from '../lib/sensor-version'
import { SensorInstallSnippets } from './sensor-install-snippets'
import {
  capacityLabel,
  hasReportedTools,
  sensorCapacity,
  sensorJobLoad,
  sensorToolRows,
  type SensorJobLoad,
} from '../lib/capabilities'
import { configHealthNeedsAttention } from '../lib/config-report'
import { controlDnsFact, withControlDnsReason, type ControlDnsFact } from '../lib/control-dns'
import { agoShort, exactTime, formatDurationShort, type Tr } from '../lib/format'
import type { ReleaseChannel } from '../lib/fleet'
import { sensorHealthChecks, type HealthCheck, type HealthCheckAction } from '../lib/health-checks'
import {
  sensorHealthIssues,
  worstIssueSeverity,
  type HealthIssue,
  type HealthIssueAction,
  type HealthIssueSeverity,
} from '../lib/health-issues'
import {
  canTakeJobs,
  isOneShotSensor,
  sensorState,
  stateIsHeartbeating,
  stateTakesJobs,
  type FleetThresholds,
} from '../lib/sensor-state'
import { formatDate, formatDateTime, formatNumber, formatTime } from '@/lib/app-locale'
import { fromValue, hrefWith } from '@/lib/context-link'

interface SensorDetailSheetProps {
  sensor: Sensor | null
  open: boolean
  onOpenChange: (open: boolean) => void
  onEdit: (sensor: Sensor) => void
  onRegenerateKey: (sensor: Sensor) => void
  onViewConfig?: (sensor: Sensor) => void
  onDelete: (sensor: Sensor) => void
  onActivate?: (sensor: Sensor) => void
  onDeactivate?: (sensor: Sensor) => void
  onRevoke?: (sensor: Sensor) => void
  /** State ladder thresholds from GET /sensors/stats. */
  thresholds?: FleetThresholds
  /** Release channel from GET /sensors/stats. */
  channel?: ReleaseChannel
  /** Scan zones (for the zone line) and the fleet (to count a zone's sensors). */
  zones?: Pick<ScanZone, 'id' | 'name' | 'ranges' | 'sensor_ids'>[]
  fleet?: Sensor[]
}

// Activity is not a tab: the Overview's activity summary opens the shared
// ActivityPanel (web/docs/ui/activity-panel.md).
type DrawerTab = 'setup' | 'overview' | 'jobs' | 'manifest' | 'tools' | 'config'

/**
 * The drawer's tabs. Setup & health only on APIs that report config health
 * (the field is present, null before the first report); first, and the tab
 * the drawer opens on, when the setup needs someone.
 */
function drawerTabs(sensor: Pick<Sensor, 'config_health'>, t: Tr): DetailTab<DrawerTab>[] {
  const tabs: DetailTab<DrawerTab>[] = [
    { value: 'overview', label: t('sensors.detail.tab.overview', 'Overview') },
    { value: 'jobs', label: t('sensors.detail.tab.jobs', 'Jobs') },
    { value: 'manifest', label: t('sensors.detail.tab.manifest', 'Manifest') },
    { value: 'config', label: t('sensors.detail.tab.config', 'Config') },
  ]
  const setup: DetailTab<DrawerTab> = {
    value: 'setup',
    label: t('sensors.detail.tab.setup', 'Setup & health'),
  }
  if (sensor.config_health === undefined) return tabs
  if (configHealthNeedsAttention(sensor.config_health)) return [setup, ...tabs]
  return [...tabs, setup]
}

function initialTab(sensor: Pick<Sensor, 'config_health'>): DrawerTab {
  return configHealthNeedsAttention(sensor.config_health) ? 'setup' : 'overview'
}

// ---------------------------------------------------------------------------
// Health: the callout (what is wrong) and the full checklist behind a toggle
// ---------------------------------------------------------------------------

const ACTION_LABEL: Record<HealthIssueAction, { key: string; en: string }> = {
  rotate_key: { key: 'sensors.detail.action.rotate_key', en: 'Rotate key' },
  install: { key: 'sensors.detail.action.install', en: 'Install command' },
  edit: { key: 'sensors.detail.action.edit', en: 'Edit sensor' },
  zones: { key: 'sensors.detail.action.zones', en: 'Zones' },
  refresh_content: { key: 'sensors.detail.action.refresh_content', en: 'Refresh content' },
}

const CALLOUT: Record<HealthIssueSeverity, { tone: DetailCalloutTone; icon: typeof Info }> = {
  critical: { tone: 'destructive', icon: CircleAlert },
  warning: { tone: 'warning', icon: AlertTriangle },
  info: { tone: 'info', icon: Info },
}

/**
 * A sensor health check as a checklist row. Key rotation and editing are
 * admin actions; reading the install command and the zones are not.
 */
function toDetailCheck(
  c: HealthCheck,
  canManage: boolean,
  canZones: boolean,
  onAction: (action: HealthCheckAction) => void,
  t: Tr
): DetailCheck {
  const showAction =
    !!c.action && (c.action === 'install' || (c.action === 'zones' ? canZones : canManage))
  return {
    key: c.key,
    status: c.status,
    label: c.label,
    text: c.text,
    aside: c.aside,
    action:
      showAction && c.action ? (
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => onAction(c.action as HealthCheckAction)}
        >
          {t(ACTION_LABEL[c.action].key, ACTION_LABEL[c.action].en)}
        </Button>
      ) : undefined,
  }
}

/** "Show error": the raw error a sensor reported, folded away. */
function RawError({ error }: { error: string }) {
  const { t } = useTranslation()
  return (
    <DetailDisclosure
      summary={t('sensors.detail.showError', 'Show the error')}
      className="mt-1 text-xs"
    >
      <p className="mt-1 rounded-md bg-background/60 p-2 font-mono break-all text-foreground">
        {redactUrlQueries(error)}
      </p>
    </DetailDisclosure>
  )
}

function IssueBody({ issue }: { issue: HealthIssue }) {
  const { t } = useTranslation()
  return (
    <>
      {(issue.text || issue.since) && (
        <span className="block">
          {issue.text}
          {issue.since && (
            <>
              {' '}
              <span className="whitespace-nowrap">
                {t('sensors.detail.since', 'Since')}{' '}
                <RelativeTime date={issue.since} className="text-inherit" />.
              </span>
            </>
          )}
        </span>
      )}
      {issue.error && <RawError error={issue.error} />}
    </>
  )
}

/**
 * What is wrong with the sensor, why, and the fix, right under the header.
 * Nothing when all is well; the full checklist is one click away either way.
 */
function HealthSummary({
  sensor,
  issues,
  checks,
  canManage,
  canZones,
  onAction,
  onActivity,
}: {
  sensor: Sensor
  issues: HealthIssue[]
  checks: HealthCheck[]
  canManage: boolean
  canZones: boolean
  onAction: (action: HealthCheckAction) => void
  onActivity: () => void
}) {
  const { t } = useTranslation()
  const [refreshing, setRefreshing] = useState(false)
  const worst = worstIssueSeverity(issues)

  // One button per distinct fix the viewer may use.
  const allowed = (a: HealthIssueAction) =>
    a === 'install'
      ? true
      : a === 'zones'
        ? canZones
        : a === 'refresh_content'
          ? canManage && !!sensor.content_refresh_supported
          : canManage
  const actions = [
    ...new Set(issues.map((i) => i.action).filter((a): a is HealthIssueAction => !!a)),
  ].filter(allowed)

  const run = async (a: HealthIssueAction) => {
    if (a !== 'refresh_content') return onAction(a)
    setRefreshing(true)
    try {
      await requestSensorContentRefresh(sensor, t)
    } finally {
      setRefreshing(false)
    }
  }

  return (
    <div className="space-y-2">
      {worst && (
        <DetailCallout
          label={t('sensors.detail.health', 'Health')}
          tone={CALLOUT[worst].tone}
          icon={CALLOUT[worst].icon}
          title={
            issues.length === 1
              ? issues[0].title
              : t('sensors.detail.problems', '{count} problems need attention', {
                  count: issues.length,
                })
          }
          actions={
            <>
              {actions.map((a, i) => (
                <Button
                  key={a}
                  type="button"
                  size="sm"
                  variant={i === 0 ? 'default' : 'outline'}
                  disabled={a === 'refresh_content' && refreshing}
                  onClick={() => void run(a)}
                >
                  {a === 'refresh_content' &&
                    (refreshing ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <RefreshCw className="h-3.5 w-3.5" />
                    ))}
                  {t(ACTION_LABEL[a].key, ACTION_LABEL[a].en)}
                </Button>
              ))}
              <Button type="button" size="sm" variant="ghost" onClick={onActivity}>
                <History className="h-3.5 w-3.5" />
                {t('sensors.detail.viewActivity', 'View activity')}
              </Button>
            </>
          }
        >
          {issues.length === 1 ? (
            <IssueBody issue={issues[0]} />
          ) : (
            <ul className="mt-1 space-y-2">
              {issues.map((i) => (
                <li key={i.key} data-issue={i.key}>
                  <span className="block font-medium text-foreground">{i.title}</span>
                  <IssueBody issue={i} />
                </li>
              ))}
            </ul>
          )}
        </DetailCallout>
      )}

      <DetailChecklist
        checks={checks.map((c) => toDetailCheck(c, canManage, canZones, onAction, t))}
        passIcon={!worst}
      />
    </div>
  )
}

// ---------------------------------------------------------------------------
// Overview: stat strip, tools & capacity, identity
// ---------------------------------------------------------------------------

/** "at 15:09" today, "on 1 Oct" before: a short anchor for a relative time. */
function clockAnchor(ms: number, now: number, t: Tr, bare = false): string {
  const d = new Date(ms)
  const sameDay = new Date(now).toDateString() === d.toDateString()
  const time = formatTime(d, { hour: '2-digit', minute: '2-digit' })
  const date = formatDate(d, { day: 'numeric', month: 'short' })
  if (bare) return sameDay ? time : date
  return sameDay
    ? t('sensors.detail.clockAt', 'at {time}', { time })
    : t('sensors.detail.clockOn', 'on {date}', { date })
}

/**
 * Jobs running against the capacity dispatch uses. Over capacity (the
 * sensor's slots dropped below the jobs it holds because its host got
 * busier) is said in words and in the warning tone, never shown as a plain
 * "2 / 1".
 */
function JobsStat({
  jobs,
  takesJobs = true,
  label,
  withFreeCaption = true,
}: {
  jobs: SensorJobLoad
  takesJobs?: boolean
  label?: string
  withFreeCaption?: boolean
}) {
  const { t } = useTranslation()
  const over = jobs.over > 0
  let caption: string | undefined
  if (over) {
    caption = t('sensors.detail.overCapacity', 'Over capacity by {count}, no new jobs', {
      count: jobs.over,
    })
  } else if (!withFreeCaption) {
    caption = undefined
  } else if (!takesJobs) {
    caption = t('sensors.detail.notTakingJobs', 'Not taking jobs')
  } else if (jobs.pressure && jobs.free < jobs.capacity - jobs.running) {
    caption = t('sensors.detail.slotsFreeBusy', '{count} slots free, host busy', {
      count: jobs.free,
    })
  } else {
    caption = t('sensors.detail.slotsFree', '{count} slots free', { count: jobs.free })
  }
  return (
    <DetailStat
      label={label ?? t('sensors.detail.jobsRunning', 'Jobs running')}
      value={jobs.running}
      unit={`/ ${jobs.capacity}`}
      tone={over ? 'warning' : 'default'}
      title={
        over
          ? t(
              'sensors.detail.overCapacityHint',
              'The sensor sizes its slots from the CPU and memory free on its host. The host got busier after these jobs started, so it now fits {capacity}. It takes no new jobs until running ones finish.',
              { capacity: jobs.capacity }
            )
          : undefined
      }
      meter={{
        value: jobs.running,
        max: Math.max(jobs.capacity, jobs.running),
        label: t('sensors.detail.slotsInUse', 'Job slots in use'),
      }}
      caption={caption}
    />
  )
}

/**
 * The headline numbers. A number the sensor has not reported is left out,
 * never shown as zero.
 */
function SensorStats({
  sensor,
  now,
  thresholds,
}: {
  sensor: Sensor
  now: number
  thresholds?: FleetThresholds
}) {
  const { t } = useTranslation()
  const state = sensorState(sensor, now, thresholds)
  const oneShot = isOneShotSensor(sensor)
  const running = stateIsHeartbeating(state)
  const jobs = sensorJobLoad(sensor)
  const takesJobs = canTakeJobs(sensor, now, thresholds)
  const started = sensor.started_at ? new Date(sensor.started_at).getTime() : NaN

  return (
    <DetailStatGrid aria-label={t('sensors.detail.keyNumbers', 'Key numbers')}>
      {!oneShot && <JobsStat jobs={jobs} takesJobs={takesJobs} />}
      {sensor.last_seen_at && (
        <DetailStat
          label={
            oneShot
              ? t('sensors.detail.lastRun', 'Last run')
              : t('sensors.detail.lastHeartbeat', 'Last heartbeat')
          }
          value={agoShort(sensor.last_seen_at, now, t)}
          title={exactTime(sensor.last_seen_at)}
          tone={
            state === 'offline'
              ? 'destructive'
              : state === 'late' || state === 'stale'
                ? 'warning'
                : 'default'
          }
          caption={
            Number.isNaN(new Date(sensor.last_seen_at).getTime())
              ? undefined
              : clockAnchor(new Date(sensor.last_seen_at).getTime(), now, t)
          }
        />
      )}
      {running && !Number.isNaN(started) && (
        <DetailStat
          label={t('sensors.detail.upFor', 'Up for')}
          value={formatDurationShort(Math.max(0, (now - started) / 1000))}
          title={exactTime(sensor.started_at)}
          caption={t('sensors.detail.sinceWhen', 'since {when}', {
            when: clockAnchor(started, now, t, true),
          })}
        />
      )}
      <DetailStat
        label={t('sensors.detail.scansToDate', 'Scans to date')}
        // The count opens the runs this sensor took a task of, with a way back.
        value={
          <Link
            href={hrefWith('/scans/runs', {
              sensor_id: sensor.id,
              from: fromValue('sensor', sensor.id),
            })}
            className="underline-offset-2 hover:underline"
            data-testid="sensor-runs"
            title={t('sensors.detail.runsLink')}
          >
            {formatNumber(sensor.total_scans)}
          </Link>
        }
        // The findings count opens the findings this sensor reported, as the
        // run drawer's count does: a bare link line under the figures read
        // as a section heading with nothing under it.
        caption={
          <Link
            href={seenByFindingsHref('seen_by_sensor_id', sensor.id)}
            // A title, not an aria-label: the link's name is its visible text, and
            // a label that does not start with it fails WCAG 2.5.3.
            className="underline-offset-2 hover:text-foreground hover:underline"
            data-testid="sensor-reported-findings"
            title={t('sensors.detail.reportedFindings', 'Findings this sensor reported')}
          >
            {sensor.total_findings === 1
              ? t('sensors.detail.findings.one', '{count} finding', {
                  count: formatNumber(sensor.total_findings),
                })
              : t('sensors.detail.findings.other', '{count} findings', {
                  count: formatNumber(sensor.total_findings),
                })}
          </Link>
        }
      />
    </DetailStatGrid>
  )
}

function ToolsAndCapacity({
  sensor,
  now,
  thresholds,
}: {
  sensor: Sensor
  now: number
  thresholds?: FleetThresholds
}) {
  const { t } = useTranslation()
  const cap = sensorCapacity(sensor)
  const reported = hasReportedTools(sensor)
  // Which installed tools its grant or local policy refuses: the same
  // availability view the Tools page and the scan pickers read.
  const { data: availability } = useToolAvailability()
  const exclusions = useMemo(
    () => sensorToolExclusions(availability?.items, sensor.id),
    [availability, sensor.id]
  )
  const platform = sensor.reported?.os
    ? [sensor.reported.os, sensor.reported.arch].filter(Boolean).join('/')
    : null
  const state = sensorState(sensor, now, thresholds)
  const live = stateTakesJobs(state)
  const load =
    live && (sensor.cpu_percent > 0 || sensor.memory_percent > 0)
      ? { cpu: Math.round(sensor.cpu_percent), mem: Math.round(sensor.memory_percent) }
      : null
  return (
    <DetailSection title={t('sensors.detail.toolsCapacity', 'Tools & capacity')}>
      <div className="space-y-2">
        <SensorToolList rows={sensorToolRows(sensor, exclusions)} />
        <p className="text-xs text-muted-foreground">
          {reported
            ? t(
                'sensors.detail.toolsReported',
                'As the sensor reported. Scans go only to tools it has installed and its grant allows.'
              )
            : t(
                'sensors.detail.toolsNotReported',
                'It has not reported its tools yet, so it gets no scans.'
              )}
        </p>
      </div>
      <DetailFieldGrid>
        <DetailField label={t('sensors.detail.concurrentJobs', 'Concurrent jobs')}>
          <span className="flex flex-col gap-0.5 tabular-nums">
            <span>{t('sensors.detail.atOnce', '{count} at once', { count: cap.effective })}</span>
            <span
              className="text-xs text-muted-foreground"
              title={t(
                'sensors.detail.dispatchHint',
                "Dispatch uses the smallest of what the sensor can run now, its operator's cap and your limit"
              )}
            >
              {cap.reported != null || cap.slots != null
                ? capacityLabel(sensor, t)
                : t('sensors.detail.limitNoReport', 'your limit {limit}; the sensor reports none', {
                    limit: cap.limit,
                  })}
            </span>
          </span>
        </DetailField>
        {(platform || load) && (
          <DetailField label={t('sensors.detail.host', 'Host')}>
            <span className="flex flex-col gap-0.5 tabular-nums">
              <span>
                {platform ?? t('sensors.detail.platformNotReported', 'Platform not reported')}
              </span>
              {load && (
                <MetaLine
                  items={[
                    <span key="cpu" className={cn(load.cpu >= 90 && 'text-warning')}>
                      {t('sensors.detail.cpu', 'CPU {pct}%', { pct: load.cpu })}
                    </span>,
                    <span key="mem" className={cn(load.mem >= 90 && 'text-warning')}>
                      {t('sensors.detail.memory', 'memory {pct}%', { pct: load.mem })}
                    </span>,
                  ]}
                />
              )}
            </span>
          </DetailField>
        )}
      </DetailFieldGrid>
    </DetailSection>
  )
}

function ProtocolValue({ sensor }: { sensor: Sensor }) {
  const { t } = useTranslation()
  const p = sensor.protocol
  if (!p) return null
  const v1 = p.deprecated || p.version < 2
  const badge = (
    <span className="inline-flex flex-wrap items-center gap-1.5">
      <SensorTag tone={v1 ? 'warning' : 'muted'}>v{p.version}</SensorTag>
      {v1 && <SensorTag tone="warning">{t('sensors.protocol.deprecated', 'deprecated')}</SensorTag>}
    </span>
  )
  return (
    <span className="flex flex-col gap-0.5">
      {p.user_agent ? (
        <Tooltip>
          <TooltipTrigger asChild>
            <span
              tabIndex={0}
              className="w-fit rounded-sm focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
              aria-label={t('sensors.protocol.label', 'Protocol v{version}, {client}', {
                version: p.version,
                client: p.user_agent,
              })}
            >
              {badge}
            </span>
          </TooltipTrigger>
          <TooltipContent className="font-mono text-xs">{p.user_agent}</TooltipContent>
        </Tooltip>
      ) : (
        badge
      )}
      {v1 && (
        <span className="text-xs text-warning">
          {t('sensors.protocol.upgrade', 'Upgrade to {version} before {date}', {
            version: PROTOCOL_V2_SENSOR_VERSION,
            date: PROTOCOL_V1_SUNSET,
          })}
        </span>
      )}
      <TransportValue protocol={p} />
    </span>
  )
}

/** Bindings a heartbeat reports (api RFC-059). */
const TRANSPORT_BINDINGS = new Set(['grpc', 'https', 'v2'])

/** Fallback reasons a sensor reports (sdk-go pkg/client transport_v3_manager.go). */
const TRANSPORT_REASONS = new Set([
  'forced_by_config',
  'not_key_bound',
  'platform_without_v3',
  'platform_without_grpc',
  'certificates_unavailable',
  'grpc_unreachable',
  'handshake_failed',
  'http2_refused',
  'stream_reset',
  'grpc_unimplemented',
  'grpc_failed',
  'https_binding_unavailable',
  'identity_refused',
  'platform_certificate_refused',
  'platform_unreachable',
  'shared_sensor',
])

/**
 * The transport of the last heartbeat and, when it is not gRPC, why, in
 * plain words; the reason code is in the tooltip.
 */
function TransportValue({ protocol }: { protocol: NonNullable<Sensor['protocol']> }) {
  const { t } = useTranslation()
  if (!protocol.binding) return null
  const binding = TRANSPORT_BINDINGS.has(protocol.binding)
    ? t(`sensors.transport.binding.${protocol.binding}`, protocol.binding)
    : protocol.binding
  const reason = protocol.fallback_reason
  return (
    <span className="flex flex-col text-xs text-muted-foreground" data-testid="sensor-transport">
      <span>{t('sensors.transport.label', 'Transport: {binding}', { binding })}</span>
      {reason ? (
        <HintText
          data-testid="sensor-transport-reason"
          contentClassName="font-mono"
          hint={t('sensors.transport.code', 'Reason code: {code}', { code: reason })}
        >
          {t(`sensors.transport.reason.${TRANSPORT_REASONS.has(reason) ? reason : 'other'}`)}
        </HintText>
      ) : null}
    </span>
  )
}

function ConnectionAndIdentity({
  sensor,
  now,
  channel,
  zoneNames,
  dnsFact,
  canManage,
  onRotateKey,
}: {
  sensor: Sensor
  now: number
  channel?: ReleaseChannel
  zoneNames: string[]
  /** The control channel's DNS state the sensor last reported. */
  dnsFact?: ControlDnsFact | null
  canManage: boolean
  /** Rotate the key; only for viewers who may (sensors:write). */
  onRotateKey?: () => void
}) {
  const { t } = useTranslation()
  const labels = Object.entries(sensor.labels ?? {})
  const host = distinctHostname(sensor)
  const created = new Date(sensor.created_at)
  return (
    <DetailSection title={t('sensors.detail.connection', 'Connection & identity')}>
      <DetailFieldGrid>
        <DetailField label={t('sensors.detail.f.version', 'Version')}>
          <SensorVersionCell sensor={sensor} channel={channel} showSdk="when-flagged" />
        </DetailField>
        {sensor.protocol && (
          <DetailField label={t('sensors.detail.f.protocol', 'Protocol')}>
            <ProtocolValue sensor={sensor} />
          </DetailField>
        )}
        <DetailField label={t('sensors.detail.f.apiKey', 'API key')}>
          <span className="flex flex-col gap-0.5">
            {sensor.api_key_prefix && (
              // The display prefix only, never key material.
              <span className="font-mono text-xs">{sensor.api_key_prefix}…</span>
            )}
            <span className="text-meta [&>span]:text-meta">
              <SensorKeyCell sensor={sensor} now={now} />
            </span>
            {sensor.key_last_used_at && (
              <span className="text-xs text-muted-foreground">
                {t('sensors.detail.keyLastUsed', 'last used')}{' '}
                <RelativeTime date={sensor.key_last_used_at} className="text-inherit" />
              </span>
            )}
            {sensor.legacy_key && (
              <span className="text-xs text-muted-foreground">
                {t('sensors.cells.legacyKeyHelp', LEGACY_KEY_EXPLANATION)}
              </span>
            )}
            {onRotateKey && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="mt-1 w-fit"
                onClick={onRotateKey}
              >
                <KeyRound className="h-3.5 w-3.5" />
                {t('sensors.detail.action.rotate_key', 'Rotate key')}
              </Button>
            )}
          </span>
        </DetailField>
        {sensor.ip_address && (
          <DetailField label={t('sensors.detail.f.connectsFrom', 'Connects from')}>
            <span className="tabular-nums">{sensor.ip_address}</span>
          </DetailField>
        )}
        {host && (
          <DetailField label={t('sensors.detail.f.hostName', 'Host name')}>{host}</DetailField>
        )}
        <DetailField label={t('sensors.detail.f.position', 'Where it stands')}>
          <SensorPositionValue sensor={sensor} canManage={canManage} />
        </DetailField>
        {zoneNames.length > 0 && (
          <DetailField label={t('sensors.detail.f.zone', 'Zone')}>
            {zoneNames.join(', ')}
          </DetailField>
        )}
        <DetailField label={t('sensors.detail.f.created', 'Created')}>
          {Number.isNaN(created.getTime()) ? null : (
            <span title={formatDateTime(created)}>
              {formatDate(created, {
                year: 'numeric',
                month: 'short',
                day: 'numeric',
              })}{' '}
              <span className="text-muted-foreground">
                (<RelativeTime date={sensor.created_at} past className="text-inherit" />)
              </span>
            </span>
          )}
        </DetailField>
        {labels.length > 0 && (
          <DetailField label={t('sensors.detail.f.labels', 'Labels')} full>
            <span className="flex flex-wrap gap-1">
              {labels.map(([k, v]) => (
                <Badge key={k} variant="secondary" className="font-normal">
                  {k}={String(v)}
                </Badge>
              ))}
            </span>
          </DetailField>
        )}
        {sensor.description && (
          <DetailField label={t('sensors.detail.f.description', 'Description')} full>
            {sensor.description}
          </DetailField>
        )}
        <DetailField label={t('sensors.detail.f.id', 'ID')} full>
          <DetailCopyId id={sensor.id} label={t('sensors.detail.sensorId', 'Sensor ID')} />
        </DetailField>
      </DetailFieldGrid>

      <DetailDisclosure summary={t('sensors.detail.moreDetails', 'More details')}>
        <DetailFieldGrid className="mt-3">
          <DetailField label={t('sensors.detail.f.typeLegacy', 'Type (legacy)')}>
            {t(`sensors.table.type.${sensor.type}`, sensor.type)}
          </DetailField>
          {sensor.started_at && (
            <DetailField label={t('sensors.detail.f.processStarted', 'Process started')}>
              {exactTime(sensor.started_at)}
            </DetailField>
          )}
          {sensor.last_offline_at && (
            <DetailField label={t('sensors.detail.f.lastOffline', 'Last offline')}>
              <RelativeTime date={sensor.last_offline_at} className="text-foreground" />
            </DetailField>
          )}
          {dnsFact?.kind === 'recovered' && dnsFact.failedAt && dnsFact.recoveredAt && (
            <DetailField label={t('sensors.detail.f.lastDisconnect', 'Last disconnect')}>
              {t('sensors.dns.recoveredWindow', 'DNS failure, from {from} to {to}', {
                from: exactTime(dnsFact.failedAt.toISOString()) ?? '',
                to: exactTime(dnsFact.recoveredAt.toISOString()) ?? '',
              })}
            </DetailField>
          )}
          {sensorSdkVersion(sensor) && (
            <DetailField label={t('sensors.detail.f.sdk', 'SDK')}>
              <SensorSdkValue sensor={sensor} />
            </DetailField>
          )}
          {sensor.sensor_commit && (
            <DetailField label={t('sensors.detail.f.commit', 'Commit')}>
              <span className="font-mono text-xs">{sensor.sensor_commit}</span>
            </DetailField>
          )}
          {sensor.sensor_build_time && (
            <DetailField label={t('sensors.detail.f.built', 'Built')}>
              {exactTime(sensor.sensor_build_time)}
            </DetailField>
          )}
          {sensor.protocol?.user_agent && (
            <DetailField label={t('sensors.detail.f.userAgent', 'User agent')} full>
              <span className="font-mono text-xs break-all">{sensor.protocol.user_agent}</span>
            </DetailField>
          )}
        </DetailFieldGrid>
      </DetailDisclosure>
    </DetailSection>
  )
}

// ---------------------------------------------------------------------------
// Jobs tab
// ---------------------------------------------------------------------------

/** Machine-reported job status -> health state (research 247: queued/run/ok/down). */
const JOB_STATUS_STATE: Record<string, HealthState> = {
  completed: 'ok',
  failed: 'down',
  running: 'run',
  acknowledged: 'run',
  pending: 'queued',
}

/** The job's kind and, when it names one, its tool: two parts, never one joined string. */
function jobTitle(c: SensorCommand): { kind: string; tool: string | null } {
  const p = (c.payload ?? {}) as Record<string, unknown>
  const tool = p.scanner ?? p.tool ?? p.scanner_type
  return {
    kind: c.type.replace(/_/g, ' '),
    tool: typeof tool === 'string' && tool ? tool : null,
  }
}

function jobTarget(c: SensorCommand): string | null {
  const p = (c.payload ?? {}) as Record<string, unknown>
  const t = p.target ?? (Array.isArray(p.targets) ? (p.targets as unknown[]).join(', ') : null)
  return typeof t === 'string' && t ? t : null
}

/** The jobs dispatched to this sensor (GET /commands?sensor_id=). */
function SensorJobs({ sensor }: { sensor: Sensor }) {
  const { t } = useTranslation()
  const canRead = useHasPermission(Permission.CommandsRead)
  const { data, isLoading, error } = useSensorCommands(sensor.id, canRead)
  if (!canRead) {
    return (
      <EmptyState
        icon={Lock}
        title={t('sensors.detail.jobs.noAccessTitle', "You can't see this sensor's jobs")}
        description={t(
          'sensors.detail.jobs.noAccessBody',
          'Viewing jobs needs the sensor commands permission. Ask an organization admin.'
        )}
        card={false}
      />
    )
  }
  if (isLoading && !data) return <Skeleton className="h-40 w-full" />
  if (error) {
    return (
      <p className="text-sm text-muted-foreground">
        {t('sensors.detail.jobs.loadError', 'Could not load the jobs.')}
      </p>
    )
  }
  const jobs = data?.data ?? []
  const oneShot = isOneShotSensor(sensor)
  const load = sensorJobLoad(sensor)
  return (
    <div className="space-y-4">
      <DetailStatGrid aria-label={t('sensors.detail.jobs.numbers', 'Job numbers')}>
        {!oneShot && (
          <JobsStat
            jobs={load}
            label={t('sensors.detail.jobs.running', 'Running')}
            withFreeCaption={false}
          />
        )}
        <DetailStat
          label={t('sensors.detail.jobs.scans', 'Scans')}
          value={formatNumber(sensor.total_scans)}
          caption={t('sensors.detail.jobs.allTime', 'all time')}
        />
        <DetailStat
          label={t('sensors.detail.jobs.findings', 'Findings')}
          value={formatNumber(sensor.total_findings)}
          caption={t('sensors.detail.jobs.allTime', 'all time')}
        />
      </DetailStatGrid>
      {oneShot && (
        <p className="text-sm text-muted-foreground">
          {t('sensors.detail.jobs.ciNote', 'A CI sensor runs its own scans.')}
        </p>
      )}
      {jobs.length === 0 ? (
        <EmptyState
          icon={Terminal}
          title={t('sensors.detail.jobs.emptyTitle', 'No jobs yet')}
          description={t(
            'sensors.detail.jobs.emptyBody',
            'Scans the platform dispatches to this sensor show up here.'
          )}
          card={false}
        />
      ) : (
        <ul className="divide-y rounded-lg border">
          {jobs.map((c) => {
            const target = jobTarget(c)
            const title = jobTitle(c)
            return (
              <li key={c.id} className="space-y-1 px-3 py-2.5 text-sm">
                <div className="flex items-center justify-between gap-2">
                  <span className="flex min-w-0 items-center gap-2">
                    <span className="truncate font-medium first-letter:uppercase">
                      {title.kind}
                    </span>
                    {title.tool && <SensorTag tone="muted">{title.tool}</SensorTag>}
                  </span>
                  <HealthStatus
                    state={JOB_STATUS_STATE[c.status] ?? 'unknown'}
                    value={c.status}
                    label={t(`sensors.detail.jobs.status.${c.status}`, c.status)}
                  />
                </div>
                {target && (
                  <p className="truncate font-mono text-meta text-muted-foreground">{target}</p>
                )}
                <NamesHidden count={c.names_hidden} text={c.status === 'failed' && c.text_hidden} />
                <MetaLine
                  items={[
                    <MetaItem key="queued" label={t('sensors.detail.jobs.queued', 'queued')}>
                      <RelativeTime date={c.created_at} past />
                    </MetaItem>,
                    c.started_at && c.completed_at ? (
                      <span key="took" className="tabular-nums">
                        {t('sensors.detail.jobs.took', 'took')}{' '}
                        {formatDurationShort(
                          (new Date(c.completed_at).getTime() - new Date(c.started_at).getTime()) /
                            1000
                        )}
                      </span>
                    ) : null,
                    c.error_message ? (
                      <span key="err" className="text-destructive">
                        {c.error_message}
                      </span>
                    ) : null,
                  ]}
                />
              </li>
            )
          })}
        </ul>
      )}
    </div>
  )
}

// ---------------------------------------------------------------------------
// Pause
// ---------------------------------------------------------------------------

/** Why a paused sensor takes no work: until when, who paused it and why. */
function PauseNote({ sensor }: { sensor: Sensor }) {
  const { t } = useTranslation()
  if (sensor.status === 'revoked' || !sensor.paused_at) return null
  return (
    <DetailCallout
      tone="warning"
      title={
        sensor.paused_until
          ? t('sensors.detail.paused.titleUntil', 'Paused until {when}', {
              when: formatDateTime(sensor.paused_until),
            })
          : t('sensors.detail.paused.title', 'Paused')
      }
    >
      {sensor.paused_by_name && (
        <p>{t('sensors.detail.paused.by', 'by {name}', { name: sensor.paused_by_name })}</p>
      )}
      {sensor.pause_reason && <p className="break-words">{sensor.pause_reason}</p>}
    </DetailCallout>
  )
}

// ---------------------------------------------------------------------------
// The drawer
// ---------------------------------------------------------------------------

/**
 * The sensor drawer. Read top to bottom: its state and why (a callout naming
 * each problem with its fix), the headline numbers, what it can do (tools,
 * capacity, scanner content), what it did (recent activity), then how it
 * connects and who it is. Jobs, Activity and the install commands are tabs.
 * It re-reads GET /sensors/{id} every 15s while open. Key and lifecycle
 * actions (rotate, pause, remove, delete) are admin actions in the ⋯ menu:
 * sensors:write and sensors:delete, held by admins and owners only since
 * api#669; pause, remove and delete are confirmed by the page.
 */
export function SensorDetailSheet({
  sensor: sensorProp,
  open,
  onOpenChange,
  onEdit,
  onRegenerateKey,
  onDelete,
  onActivate,
  onDeactivate,
  onRevoke,
  thresholds,
  channel,
  zones,
  fleet,
}: SensorDetailSheetProps) {
  const { data: live } = useSensor(open && sensorProp ? sensorProp.id : null, {
    refreshInterval: SENSOR_REFRESH_MS,
  })
  // The Control channel sparkline (RFC-035): the last 24 h of heartbeats.
  const { data: heartbeatHistory } = useSensorHeartbeatHistory(
    open && sensorProp ? sensorProp.id : null
  )
  // The setup report: a DNS failure the sensor reported names why it went
  // offline (runtime.control_dns). Shared with the setup tab's request.
  const { data: configReport } = useSensorConfigReport(open && sensorProp ? sensorProp.id : null)
  const now = useNow()
  const router = useRouter()
  const { t } = useTranslation()
  const canWrite = useHasPermission(Permission.SensorsWrite)
  const actionPerms = useSensorActionPerms()
  const canReadZones = useHasPermission(Permission.ScanZonesRead)
  // Re-pair needs a code (sensors:pair); approving it needs sensors:approve,
  // which the review step checks.
  const canPair = useHasPermission(Permission.SensorsPair)
  const [repairOpen, setRepairOpen] = useState(false)
  const [tab, setTab] = useState<DrawerTab>('overview')
  const activityRef = useRef<EntityActivityHandle>(null)
  const [shownId, setShownId] = useState<string | null>(null)
  if (sensorProp && sensorProp.id !== shownId) {
    // Another sensor: start on its overview, or on its setup when that needs someone.
    setShownId(sensorProp.id)
    setTab(initialTab(sensorProp))
  }
  if (!sensorProp) return null
  const sensor = live && live.id === sensorProp.id ? live : sensorProp
  // Tool settings: owners and administrators only (the API enforces it too).
  const tabs = canWrite
    ? [...drawerTabs(sensor, t), { value: 'tools' as const, label: t('sensors.toolSettings.tab') }]
    : drawerTabs(sensor, t)

  const checks = sensorHealthChecks(
    sensor,
    {
      now,
      thresholds,
      channel: channel ?? {},
      zones,
      fleet,
      protocolV2Version: PROTOCOL_V2_SENSOR_VERSION,
      protocolV1Sunset: PROTOCOL_V1_SUNSET,
    },
    t
  )
  const dnsFact = controlDnsFact(configReport)
  const issues = withControlDnsReason(
    sensorHealthIssues(sensor, checks, now, thresholds, t),
    dnsFact,
    t
  )
  const handleAction = (action: HealthCheckAction) => {
    if (action === 'rotate_key') onRegenerateKey(sensor)
    else if (action === 'edit') onEdit(sensor)
    else if (action === 'install') setTab('config')
    else if (action === 'zones') {
      onOpenChange(false)
      router.push(hrefWith('/sensors', { tab: 'zones', from: fromValue('sensor', sensor.id) }))
    }
  }

  const can = sensorActions(sensor, actionPerms)
  const oneShot = isOneShotSensor(sensor)
  const role =
    sensorRoleOf(sensor.type) === 'collector'
      ? t('sensors.detail.role.collector', 'Collector')
      : t('sensors.detail.role.scanner', 'Scanner')
  const mode = oneShot
    ? t('sensors.detail.mode.ci', 'CI (one-shot)')
    : t('sensors.detail.mode.longRunning', 'Long-running')
  const zoneNames = (zones ?? []).filter((z) => z.sensor_ids.includes(sensor.id)).map((z) => z.name)
  // The subline: what it is and where it runs. The host name only when it
  // says something the name does not.
  const subline = [
    role,
    mode,
    distinctHostname(sensor),
    sensor.ip_address ?? null,
    zoneNames.length > 0
      ? t('sensors.detail.zoneLine', 'zone {names}', { names: zoneNames.join(', ') })
      : null,
  ].filter((p): p is string => !!p)

  const menu: DetailMenuItem[] = []
  if (can.rotate)
    menu.push({
      label: t('sensors.detail.action.rotate_key', 'Rotate key'),
      icon: KeyRound,
      onSelect: () => onRegenerateKey(sensor),
    })
  if (can.pause && onDeactivate)
    menu.push({
      label: t('sensors.table.action.pause'),
      icon: Pause,
      onSelect: () => onDeactivate(sensor),
    })
  if (can.resume && onActivate)
    menu.push({
      label: t('sensors.table.action.resume'),
      icon: Play,
      onSelect: () => onActivate(sensor),
    })
  // A shared or revoked sensor cannot be re-paired (the API answers 404).
  if (canPair && sensor.status !== 'revoked' && !isOneShotSensor(sensor))
    menu.push({
      label: t('sensors.repair.menu'),
      icon: RotateCcwKey,
      onSelect: () => setRepairOpen(true),
    })
  if (can.remove && onRevoke)
    menu.push({
      label: t('sensors.table.action.remove'),
      icon: Ban,
      destructive: true,
      separatorBefore: true,
      onSelect: () => onRevoke(sensor),
    })
  if (can.deleteForGood)
    menu.push({
      label: t('sensors.table.action.deleteForGood'),
      icon: Trash2,
      destructive: true,
      separatorBefore: true,
      onSelect: () => {
        onDelete(sensor)
        onOpenChange(false)
      },
    })

  return (
    <>
      <DetailSheet
        open={open}
        onOpenChange={onOpenChange}
        panel={tab}
        header={
          <DetailHeader
            title={sensor.name}
            badges={
              <>
                <SensorStateBadge sensor={sensor} now={now} thresholds={thresholds} />
                <ProtocolTag sensor={sensor} />
                <ConfigHealthTag health={sensor.config_health} />
                <SensorPostureTag
                  sensor={sensor}
                  onOpen={() => {
                    setTab('overview')
                    // After the overview has rendered.
                    requestAnimationFrame(() =>
                      scrollDetailBodyTo(document.getElementById(SENSOR_POSTURE_SECTION_ID))
                    )
                  }}
                />
              </>
            }
            meta={subline}
            menu={menu}
            onClose={() => onOpenChange(false)}
            actions={
              <>
                {canWrite && (
                  <Button size="sm" onClick={() => onEdit(sensor)}>
                    <Pencil className="h-4 w-4" />
                    {t('sensors.detail.edit', 'Edit')}
                  </Button>
                )}
                <Button size="sm" variant="outline" onClick={() => setTab('config')}>
                  <Terminal className="h-4 w-4" />
                  {t('sensors.detail.action.install', 'Install command')}
                </Button>
                {!canWrite && (
                  <span className="inline-flex items-center gap-1 text-xs text-muted-foreground">
                    <Lock className="h-3 w-3" aria-hidden />
                    {t('sensors.detail.needsAdmin', 'Editing, keys and pausing need an admin')}
                  </span>
                )}
              </>
            }
          />
        }
        tabs={<DetailTabs tabs={tabs} value={tab} onValueChange={setTab} />}
      >
        {tab === 'overview' && (
          <div className="space-y-5">
            <PauseNote sensor={sensor} />
            <HealthSummary
              sensor={sensor}
              issues={issues}
              checks={checks}
              canManage={canWrite}
              canZones={canReadZones}
              onAction={handleAction}
              onActivity={() => activityRef.current?.open()}
            />

            <SensorStats sensor={sensor} now={now} thresholds={thresholds} />
            <SensorReadinessChecklist sensorId={sensor.id} />

            <DetailSections>
              {(!oneShot || sensorToolRows(sensor).length > 0) && (
                <ToolsAndCapacity sensor={sensor} now={now} thresholds={thresholds} />
              )}
              {(sensor.content?.length ?? 0) > 0 && (
                <SensorContentSection sensor={sensor} now={now} canManage={canWrite} />
              )}
              {(sensor.control || hasHeartbeatHistory(heartbeatHistory)) && (
                <SensorControlSection sensor={sensor} now={now} history={heartbeatHistory} />
              )}
              {sensor.load?.resources?.pressure && <HostPressureSection sensor={sensor} />}
              {sensor.posture && <SensorPostureSection sensor={sensor} />}
              {sensor.local_policy && <SensorLocalPolicySection sensor={sensor} />}
              <SensorGrantSection sensorId={sensor.id} sensorType={sensor.type} />
              {!oneShot && (
                <SensorNetworkPathSection
                  sensorId={sensor.id}
                  capabilities={sensor.reported?.capabilities ?? null}
                />
              )}
              <SensorRecentActivity
                ref={activityRef}
                sensorId={sensor.id}
                sensorName={sensor.name}
              />
              <ConnectionAndIdentity
                sensor={sensor}
                now={now}
                dnsFact={dnsFact}
                channel={channel}
                zoneNames={zoneNames}
                canManage={canWrite}
                onRotateKey={can.rotate ? () => onRegenerateKey(sensor) : undefined}
              />
            </DetailSections>
          </div>
        )}

        {tab === 'setup' && <SensorSetupTab sensor={sensor} />}

        {tab === 'jobs' && <SensorJobs sensor={sensor} />}

        {tab === 'manifest' && <SensorManifestTab sensor={sensor} now={now} />}

        {tab === 'tools' && canWrite && <SensorToolSettingsSection sensorId={sensor.id} />}

        {tab === 'config' && (
          <div className="space-y-3">
            <p className="text-sm text-muted-foreground">
              {t(
                'sensors.detail.configIntro',
                'Run one of these on the host that should scan. The key is shown only when it is issued, so the commands read it from {env}.',
                { env: '\u0000' }
              )
                .split('\u0000')
                .flatMap((part, i) =>
                  i === 0
                    ? [part]
                    : [
                        <span key="env" className="font-mono">
                          OPENCTEM_API_KEY
                        </span>,
                        part,
                      ]
                )}
              {canWrite
                ? ` ${t('sensors.detail.configRotate', 'Rotate the key (⋯ menu) to get a new one.')}`
                : ''}
            </p>
            <SensorInstallSnippets sensorId={sensor.id} />
          </div>
        )}
      </DetailSheet>
      {canPair && (
        <RepairSensorDialog sensor={sensor} open={repairOpen} onOpenChange={setRepairOpen} />
      )}
    </>
  )
}
