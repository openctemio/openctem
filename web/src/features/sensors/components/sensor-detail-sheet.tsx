'use client'

import { useMemo, useState } from 'react'
import { useRouter } from 'next/navigation'
import {
  AlertTriangle,
  CircleAlert,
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
import { KeyValueList, type KeyValueItem } from '@/features/shared/components/text-layout'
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
import {
  CloneChoice,
  isCloned,
  OfflineFix,
  SensorBanner,
  type CloneAnswer,
} from './sensor-drawer-state'
import { Fold } from './sensor-fold'
import { RepairSensorDialog } from './sensor-repair-dialog'
import type { RepairReason } from '@/lib/api/sensor-pairing-hooks'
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
import { postureIssues } from '../lib/posture'
import { displayOf } from '../lib/display-state'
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

type DrawerTab = 'overview' | 'jobs' | 'access' | 'technical'

/** Four tabs, always in this order; the drawer opens on the first. */
function drawerTabs(t: Tr): DetailTab<DrawerTab>[] {
  return [
    { value: 'overview', label: t('sensors.detail.tab.overview', 'Overview') },
    { value: 'jobs', label: t('sensors.detail.tab.jobs', 'Jobs') },
    { value: 'access', label: t('sensors.drawer.accessLabel', 'What it may scan') },
    { value: 'technical', label: t('sensors.detail.tab.technical', 'Technical') },
  ]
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
  canManage,
  canZones,
  onAction,
}: {
  sensor: Sensor
  issues: HealthIssue[]
  canManage: boolean
  canZones: boolean
  onAction: (action: HealthCheckAction) => void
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

  if (!worst) return null
  return (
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
        actions.length > 0 ? (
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
          </>
        ) : undefined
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
        <DetailField label={t('sensors.detail.f.kind', 'Kind')}>
          <MetaLine
            items={[
              <span key="role">
                {sensorRoleOf(sensor.type) === 'collector'
                  ? t('sensors.detail.role.collector', 'Collector')
                  : t('sensors.detail.role.scanner', 'Scanner')}
              </span>,
              <span key="mode">
                {isOneShotSensor(sensor)
                  ? t('sensors.detail.mode.ci', 'CI (one-shot)')
                  : t('sensors.detail.mode.longRunning', 'Long-running')}
              </span>,
            ]}
          />
        </DetailField>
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
function SensorJobs({
  sensor,
  now,
  thresholds,
}: {
  sensor: Sensor
  now: number
  thresholds?: FleetThresholds
}) {
  const { t } = useTranslation()
  const canRead = useHasPermission(Permission.CommandsRead)
  const { data, isLoading, error } = useSensorCommands(sensor.id, canRead)
  const stats = <SensorStats sensor={sensor} now={now} thresholds={thresholds} />
  if (!canRead) {
    return (
      <div className="space-y-4">
        {stats}
        <EmptyState
          icon={Lock}
          title={t('sensors.detail.jobs.noAccessTitle', "You can't see this sensor's jobs")}
          description={t(
            'sensors.detail.jobs.noAccessBody',
            'Viewing jobs needs the sensor commands permission. Ask an organization admin.'
          )}
          card={false}
        />
      </div>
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
  return (
    <div className="space-y-4">
      {stats}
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
// The drawer
// ---------------------------------------------------------------------------

/**
 * The sensor drawer. One sentence about its state, then four tabs. Overview
 * answers "is it all right, and if not what do I do"; the rest of what a
 * sensor reports is in closed boxes there, or in Technical.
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
  const [repair, setRepair] = useState<{ reason?: RepairReason } | null>(null)
  const [tab, setTab] = useState<DrawerTab>('overview')
  const [installOpen, setInstallOpen] = useState(false)
  const [protectionOpen, setProtectionOpen] = useState(false)
  const [shownId, setShownId] = useState<string | null>(null)
  if (sensorProp && sensorProp.id !== shownId) {
    // Another sensor: start on its overview, every box closed.
    setShownId(sensorProp.id)
    setTab('overview')
    setInstallOpen(false)
    setProtectionOpen(false)
    setRepair(null)
  }
  if (!sensorProp) return null
  const sensor = live && live.id === sensorProp.id ? live : sensorProp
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
  const showInstall = () => {
    setTab('technical')
    setInstallOpen(true)
  }
  const handleAction = (action: HealthCheckAction) => {
    if (action === 'rotate_key') onRegenerateKey(sensor)
    else if (action === 'edit') onEdit(sensor)
    else if (action === 'install') showInstall()
    else if (action === 'zones') {
      onOpenChange(false)
      router.push(hrefWith('/sensors', { tab: 'zones', from: fromValue('sensor', sensor.id) }))
    }
  }

  const can = sensorActions(sensor, actionPerms)
  const oneShot = isOneShotSensor(sensor)
  const zonesOfSensor = (zones ?? []).filter((z) => z.sensor_ids.includes(sensor.id))
  const zoneNames = zonesOfSensor.map((z) => z.name)
  // The subline: where it is.
  const subline = [
    sensor.ip_address ?? null,
    zoneNames.length > 0
      ? t('sensors.detail.zoneLine', 'zone {names}', { names: zoneNames.join(', ') })
      : null,
  ].filter((p): p is string => !!p)

  // A shared, CI or revoked sensor cannot be paired again (the API answers 404).
  const mayPair = canPair && sensor.status !== 'revoked' && !oneShot
  const display = displayOf(sensor, now, thresholds)
  // Removed for good: its history is read, nothing on it is changed or repaired.
  const removed = display.state === 'removed' || sensor.status === 'revoked'
  const cloned = isCloned(sensor) && !removed
  // Silent after having connected: the drawer shows what to do on its host.
  const lost =
    !cloned &&
    display.state === 'offline' &&
    display.reason !== 'never_connected' &&
    !!sensor.last_seen_at
  // What the banner and the fix above already say is not said twice.
  const heartbeatSaid = lost || removed || display.exact === 'disabled'
  const shown = removed ? [] : heartbeatSaid ? issues.filter((i) => i.key !== 'heartbeat') : issues
  const shownKeys = new Set(
    (heartbeatSaid ? [...shown, { key: 'heartbeat' }] : shown).map((i) => i.key.split(':')[0])
  )
  const otherChecks = checks.filter((c) => !shownKeys.has(c.key))
  const passedWords = lost
    ? t('sensors.drawer.checks.offline', undefined, { count: otherChecks.length })
    : shown.length > 0
      ? t('sensors.drawer.checks.other', undefined, { count: otherChecks.length })
      : t('sensors.drawer.checks.all', undefined, { count: otherChecks.length })
  const allOthersPass = otherChecks.every((c) => c.status === 'ok' || c.status === 'info')

  const canAnswerClone = mayPair || can.rotate
  const needsRepair = cloned || lost || shown.length > 0
  const onCloneAnswer = (answer: CloneAnswer) => {
    // A key-bound sensor pairs again; one with a bearer key gets a new key.
    if (mayPair && (answer === 'copied' || sensor.auth_kind === 'key_bound'))
      setRepair({ reason: answer === 'unknown' ? 'key_compromised' : undefined })
    else onRegenerateKey(sensor)
  }

  const menu: DetailMenuItem[] = []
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
  if (mayPair)
    menu.push({
      label: t('sensors.repair.menu'),
      icon: RotateCcwKey,
      onSelect: () => setRepair({}),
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

  const version = <SensorVersionCell sensor={sensor} channel={channel} showSdk={false} inline />
  const lastSignal = sensor.last_seen_at ? (
    <span title={exactTime(sensor.last_seen_at)}>{agoShort(sensor.last_seen_at, now, t)}</span>
  ) : null
  const load = sensorJobLoad(sensor)
  const fact = (key: string, value: React.ReactNode): KeyValueItem | null =>
    value ? { key, label: t(`sensors.drawer.fact.${key}`), value } : null
  const zoneText = zoneNames.join(', ')
  const facts = (
    removed
      ? [fact('lastSignal', lastSignal), fact('version', version), fact('zone', zoneText)]
      : lost
        ? [fact('lastReport', lastSignal), fact('version', version), fact('zone', zoneText)]
        : cloned
          ? [fact('lastSignal', lastSignal), fact('version', version), fact('zone', zoneText)]
          : [
              fact('lastSignal', lastSignal),
              fact('version', version),
              fact('jobs', oneShot ? null : `${load.running} / ${load.capacity}`),
            ]
  ).filter((f): f is KeyValueItem => !!f)

  const setupAttention = !removed && configHealthNeedsAttention(sensor.config_health)
  const gaps = postureIssues(sensor).length
  const toolNames = sensorToolRows(sensor)
    .map((r) => r.name)
    .join(', ')
  // A box already has its title: the section's own is read, not shown again.
  const untitled = '[&_[data-slot=detail-section-head]>h3]:sr-only'

  return (
    <>
      <DetailSheet
        open={open}
        onOpenChange={onOpenChange}
        panel={tab}
        header={
          <>
            <DetailHeader
              title={sensor.name}
              meta={subline}
              menu={menu}
              onClose={() => onOpenChange(false)}
              actions={
                can.edit ? (
                  <Button size="sm" onClick={() => onEdit(sensor)}>
                    <Pencil className="h-4 w-4" />
                    {t('sensors.detail.edit', 'Edit')}
                  </Button>
                ) : undefined
              }
            />
            <div className="mt-3">
              <SensorBanner
                sensor={sensor}
                now={now}
                thresholds={thresholds}
                zones={zones ?? []}
                fleet={fleet ?? []}
                problem={shown[0] ?? null}
              />
            </div>
          </>
        }
        tabs={<DetailTabs tabs={drawerTabs(t)} value={tab} onValueChange={setTab} />}
      >
        {tab === 'overview' && (
          <div className="space-y-5">
            {needsRepair && !canWrite && !canPair && (
              <p className="flex items-start gap-2 text-sm text-muted-foreground">
                <Lock className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
                {t('sensors.drawer.viewOnly')}
              </p>
            )}
            {cloned && canAnswerClone && <CloneChoice key={sensor.id} onNext={onCloneAnswer} />}
            {lost && (
              <OfflineFix
                sensor={sensor}
                onPair={mayPair ? () => setRepair({}) : undefined}
                onInstall={showInstall}
              />
            )}
            {!removed && (
              <HealthSummary
                sensor={sensor}
                issues={shown}
                canManage={canWrite}
                canZones={canReadZones}
                onAction={handleAction}
              />
            )}
            {setupAttention && <SensorSetupTab sensor={sensor} />}
            {sensor.can_scan === false && !lost && !cloned && !removed && (
              <SensorReadinessChecklist sensorId={sensor.id} blockersOnly />
            )}
            {!removed && (
              <DetailChecklist
                checks={otherChecks.map((c) =>
                  toDetailCheck(c, canWrite, canReadZones, handleAction, t)
                )}
                passIcon={allOthersPass}
                summary={allOthersPass ? passedWords : undefined}
              />
            )}

            {facts.length > 0 && (
              <DetailSection title={t('sensors.drawer.connection')}>
                <KeyValueList items={facts} />
              </DetailSection>
            )}

            <DetailSection title={t('sensors.drawer.about')}>
              <div className="divide-y rounded-lg border bg-card">
                {(!oneShot || sensorToolRows(sensor).length > 0) && (
                  <Fold plain title={t('sensors.drawer.box.tools')} aside={toolNames || undefined}>
                    <div className={untitled}>
                      <ToolsAndCapacity sensor={sensor} now={now} thresholds={thresholds} />
                    </div>
                  </Fold>
                )}
                {(sensor.content?.length ?? 0) > 0 && (
                  <Fold plain title={t('sensors.drawer.box.content')}>
                    <div className={untitled}>
                      <SensorContentSection sensor={sensor} now={now} canManage={can.edit} />
                    </div>
                  </Fold>
                )}
                {sensor.load?.resources?.pressure && (
                  <Fold plain title={t('sensors.drawer.box.load')}>
                    <div className={untitled}>
                      <HostPressureSection sensor={sensor} />
                    </div>
                  </Fold>
                )}
                {(sensor.posture || sensor.local_policy) && (
                  <Fold
                    plain
                    title={t('sensors.drawer.box.protection')}
                    aside={
                      !sensor.posture
                        ? undefined
                        : gaps === 0
                          ? t('sensors.drawer.box.complete')
                          : t('sensors.drawer.box.gaps', undefined, { count: gaps })
                    }
                    open={protectionOpen}
                    onOpenChange={setProtectionOpen}
                  >
                    {sensor.posture && <SensorPostureSection sensor={sensor} />}
                    {sensor.local_policy && <SensorLocalPolicySection sensor={sensor} />}
                  </Fold>
                )}
                {sensor.config_health !== undefined && !setupAttention && !removed && (
                  <Fold plain title={t('sensors.drawer.box.setup')}>
                    <SensorSetupTab sensor={sensor} />
                  </Fold>
                )}
                <Fold plain title={t('sensors.drawer.box.activity')}>
                  <div className={untitled}>
                    <SensorRecentActivity sensorId={sensor.id} sensorName={sensor.name} />
                  </div>
                </Fold>
              </div>
            </DetailSection>
          </div>
        )}

        {tab === 'jobs' && <SensorJobs sensor={sensor} now={now} thresholds={thresholds} />}

        {tab === 'access' && (
          <div className="space-y-5">
            {!removed && <SensorReadinessChecklist sensorId={sensor.id} />}
            <SensorGrantSection sensorId={sensor.id} sensorType={sensor.type} readOnly={removed} />
            <DetailSection title={t('sensors.detail.f.zone', 'Zone')}>
              {zonesOfSensor.length === 0 ? (
                // empty-state-ok: one fact under its section title, not an empty section
                <p className="text-sm text-muted-foreground">{t('sensors.drawer.noZone')}</p>
              ) : (
                <ul className="flex flex-wrap gap-x-4 gap-y-1 text-sm">
                  {zonesOfSensor.map((z) => (
                    <li key={z.id}>
                      {canReadZones ? (
                        <Link
                          href={hrefWith('/sensors', {
                            tab: 'zones',
                            from: fromValue('sensor', sensor.id),
                          })}
                          className="underline underline-offset-2"
                        >
                          {z.name}
                        </Link>
                      ) : (
                        z.name
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </DetailSection>
          </div>
        )}

        {tab === 'technical' && (
          <div className="space-y-5">
            <div className="flex flex-wrap items-center gap-2 empty:hidden">
              <ProtocolTag sensor={sensor} />
              <ConfigHealthTag health={sensor.config_health} />
              <SensorPostureTag
                sensor={sensor}
                onOpen={() => {
                  setTab('overview')
                  setProtectionOpen(true)
                  // After the overview has rendered.
                  requestAnimationFrame(() =>
                    scrollDetailBodyTo(document.getElementById(SENSOR_POSTURE_SECTION_ID))
                  )
                }}
              />
            </div>
            {!removed && (
              <Fold
                title={t('sensors.detail.action.install', 'Install command')}
                open={installOpen}
                onOpenChange={setInstallOpen}
              >
                <p className="text-sm text-muted-foreground">{t('sensors.drawer.install.intro')}</p>
                {sensor.auth_kind !== 'key_bound' && (
                  <p className="text-sm text-muted-foreground">
                    {t('sensors.drawer.install.key', undefined, { env: '\u0000' })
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
                    {can.rotate ? ` ${t('sensors.drawer.install.rotate')}` : ''}
                  </p>
                )}
                <SensorInstallSnippets sensorId={sensor.id} />
              </Fold>
            )}
            <Fold title={t('sensors.drawer.manifest.title')}>
              <SensorManifestTab sensor={sensor} now={now} />
            </Fold>
            {/* Tool settings: owners and administrators only (the API enforces it too). */}
            {can.edit && (
              <Fold title={t('sensors.drawer.toolSettings.title')}>
                <SensorToolSettingsSection sensorId={sensor.id} />
              </Fold>
            )}
            {(sensor.control || hasHeartbeatHistory(heartbeatHistory)) && (
              <SensorControlSection sensor={sensor} now={now} history={heartbeatHistory} />
            )}
            {!oneShot && !removed && (
              <SensorNetworkPathSection
                sensorId={sensor.id}
                capabilities={sensor.reported?.capabilities ?? null}
              />
            )}
            <ConnectionAndIdentity
              sensor={sensor}
              now={now}
              dnsFact={dnsFact}
              channel={channel}
              zoneNames={zoneNames}
              canManage={can.edit}
              onRotateKey={can.rotate ? () => onRegenerateKey(sensor) : undefined}
            />
          </div>
        )}
      </DetailSheet>
      {canPair && (
        <RepairSensorDialog
          sensor={sensor}
          open={!!repair}
          initialReason={repair?.reason}
          onOpenChange={(next) => !next && setRepair(null)}
        />
      )}
    </>
  )
}
