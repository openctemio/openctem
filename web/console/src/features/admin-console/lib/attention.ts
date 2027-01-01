import {
  adminHas,
  type AdminIdentity,
  type AdminOperations,
  type AdminOverview,
  type AdminRole,
  type AdminSystem,
} from '../types'
import type { NamedVar } from './named-vars'
import { daysLeft, formatBytes, hoursAgo } from './system'
import { jobNeedsAttention } from './operations'
import { PLATFORM_SENSORS_URL } from './installation-health'

export type AttentionSeverity = 'critical' | 'warning' | 'info'

/** One thing on the console overview that needs an administrator. */
export interface AttentionItem {
  id: string
  severity: AttentionSeverity
  /** Dictionary key and English fallback of the headline. */
  titleKey: string
  title: string
  detailKey: string
  detail: string
  /** Values substituted into title and detail ({count}, {name}, ...). */
  vars?: Record<string, string | number>
  /** Values of `vars` that are identifiers, read in words. */
  named?: NamedVar[]
  /** Where the one-click action goes; none when no console page handles it yet. */
  href?: string
  actionKey?: string
  action?: string
}

const SEVERITY_RANK: Record<AttentionSeverity, number> = { critical: 0, warning: 1, info: 2 }

/** Sensor jobs waiting longer than this are worth a look. */
export const STALE_COMMAND_SECONDS = 15 * 60

/**
 * Turns the overview counts into the attention queue, most severe first. An
 * action link is offered only to an administrator who can act on it (the page
 * behind it still enforces the permission).
 */
export function buildAttention(
  o: AdminOverview,
  subject: AdminIdentity | AdminRole
): AttentionItem[] {
  const who: AdminIdentity =
    typeof subject === 'string' ? ({ role: subject } as AdminIdentity) : subject
  const items: AttentionItem[] = []
  const p = o.platform

  if (p.schema_dirty) {
    items.push({
      id: 'schema-dirty',
      severity: 'critical',
      titleKey: 'admin.attention.schemaDirty.title',
      title: 'A database migration stopped midway',
      detailKey: 'admin.attention.schemaDirty.detail',
      detail:
        'Migration {version} is marked dirty. Fix it and re-run the migrations before the next deploy.',
      vars: { version: p.schema_version },
      href: '/health#schema',
      actionKey: 'admin.attention.seeSchema',
      action: 'See how to fix',
    })
  } else if (p.schema_known && p.schema_shipped > 0 && p.schema_version < p.schema_shipped) {
    items.push({
      id: 'schema-behind',
      severity: 'critical',
      titleKey: 'admin.attention.schemaBehind.title',
      title: 'The database schema is behind this release',
      detailKey: 'admin.attention.schemaBehind.detail',
      detail: 'Applied {applied}, this release ships {shipped}. Run the migrations.',
      vars: { applied: p.schema_version, shipped: p.schema_shipped },
      href: '/health#schema',
      actionKey: 'admin.attention.seeSchema',
      action: 'See how to fix',
    })
  } else if (p.schema_known && p.schema_shipped > 0 && p.schema_version > p.schema_shipped) {
    items.push({
      id: 'schema-ahead',
      severity: 'warning',
      titleKey: 'admin.attention.schemaAhead.title',
      title: 'The API is older than the database schema',
      detailKey: 'admin.attention.schemaAhead.detail',
      detail: 'Applied {applied}, this release ships {shipped}. Was the API rolled back?',
      vars: { applied: p.schema_version, shipped: p.schema_shipped },
      href: '/health#schema',
      actionKey: 'admin.attention.seeSchema',
      action: 'See how to fix',
    })
  }

  if (o.security.break_glass_sign_ins_7d > 0) {
    items.push({
      id: 'break-glass-used',
      severity: 'critical',
      titleKey: 'admin.attention.breakGlass.title',
      title: 'Emergency access was used',
      detailKey: 'admin.attention.breakGlass.detail',
      detail:
        '{count, plural, one {# emergency sign-in} other {# emergency sign-ins}} in the last 7 days. Confirm each was expected.',
      vars: { count: o.security.break_glass_sign_ins_7d },
      href: '/security/activity?kind=all&action=console.break_glass_sign_in',
      actionKey: 'admin.attention.review',
      action: 'Review',
    })
  }

  if (o.organizations.without_owner > 0) {
    const first = o.organizations.without_owner_sample[0]
    const one = o.organizations.without_owner === 1 && first
    items.push({
      id: 'orgs-without-owner',
      severity: 'warning',
      titleKey: 'admin.attention.noOwner.title',
      title: 'Organizations without an owner',
      detailKey: one ? 'admin.attention.noOwner.detailOne' : 'admin.attention.noOwner.detail',
      detail: one
        ? '{name} has no owner: nobody can manage its members, sign-in or plan.'
        : '{count} organizations have no owner: nobody can manage their members, sign-in or plan.',
      vars: { count: o.organizations.without_owner, name: first ? first.name : '' },
      href: one ? `/organizations/${first.id}?tab=users` : '/organizations?owner=none',
      actionKey: adminHas(who, 'platform.tenants.owner_bootstrap')
        ? 'admin.attention.addOwner'
        : 'admin.attention.view',
      action: adminHas(who, 'platform.tenants.owner_bootstrap') ? 'Add an owner' : 'View',
    })
  }

  const access = o.requests?.access_pending ?? 0
  if (access > 0) {
    const days = Math.floor((o.requests?.access_oldest_pending_seconds ?? 0) / 86400)
    items.push({
      id: 'access-requests',
      // Someone is waiting for an organization; after two days it is late.
      severity: days >= 2 ? 'warning' : 'info',
      titleKey: 'admin.attention.accessRequests.title',
      title: 'Access requests waiting',
      detailKey: 'admin.attention.accessRequests.detail',
      detail:
        '{count, plural, one {# request} other {# requests}} for an organization; the oldest has waited {days, plural, =0 {less than a day} one {# day} other {# days}}.',
      vars: { count: access, days },
      href: '/requests',
      actionKey: 'admin.attention.review',
      action: 'Review',
    })
  }

  const approvals = o.requests?.approvals_waiting ?? 0
  if (approvals > 0) {
    const hours = Math.floor((o.requests?.approvals_oldest_pending_seconds ?? 0) / 3600)
    items.push({
      id: 'approvals-waiting',
      // Another administrator cannot go on until this is decided.
      severity: 'warning',
      titleKey: 'admin.attention.approvals.title',
      title: 'Approvals waiting for you',
      detailKey: 'admin.attention.approvals.detail',
      detail:
        '{count, plural, one {# request} other {# requests}} from another platform owner; the oldest has waited {hours, plural, =0 {less than an hour} one {# hour} other {# hours}}. A request ends after 24 hours.',
      vars: { count: approvals, hours },
      href: '/security/approvals',
      actionKey: 'admin.attention.review',
      action: 'Review',
    })
  }

  if (o.security.failed_admin_actions_24h > 0) {
    items.push({
      id: 'failed-admin-actions',
      severity: 'warning',
      titleKey: 'admin.attention.failedActions.title',
      title: 'Refused administrator actions',
      detailKey: 'admin.attention.failedActions.detail',
      detail: '{count} refused or failed in the last 24 hours (wrong codes, denied roles, errors).',
      vars: { count: o.security.failed_admin_actions_24h },
      href: '/security/activity?kind=all&outcome=failure',
      actionKey: 'admin.attention.review',
      action: 'Review',
    })
  }

  const bursts = o.security.signup_bursts_24h ?? 0
  if (bursts > 0) {
    items.push({
      id: 'signup-bursts',
      severity: 'warning',
      titleKey: 'admin.attention.signupBursts.title',
      title: 'Unusually many sign-ups',
      detailKey: 'admin.attention.signupBursts.detail',
      detail:
        '{count, plural, one {# alert} other {# alerts}} in the last 24 hours: many sign-ups from one network or email domain.',
      vars: { count: bursts },
      href: '/security/activity?kind=all&action=platform.signup_burst',
      actionKey: 'admin.attention.review',
      action: 'Review',
    })
  }

  if (o.security.break_glass_tests_overdue > 0) {
    // Everyone gets the way there; the page offers the elevation to record it.
    const canManage = adminHas(who, 'platform.admins.manage')
    items.push({
      id: 'break-glass-test-overdue',
      severity: 'warning',
      titleKey: 'admin.attention.breakGlassTest.title',
      title: 'Emergency access test overdue',
      detailKey: 'admin.attention.breakGlassTest.detail',
      detail:
        '{count, plural, one {# emergency-access account} other {# emergency-access accounts}} not tested in 90 days.',
      vars: { count: o.security.break_glass_tests_overdue },
      href: '/security/administrators',
      actionKey: canManage ? 'admin.attention.test' : 'admin.attention.review',
      action: canManage ? 'Record a test' : 'Review',
    })
  }

  if (p.platform_sensors.offline > 0) {
    items.push({
      id: 'platform-sensors-offline',
      severity: 'warning',
      titleKey: 'admin.attention.sensorsOffline.title',
      title: 'Platform sensors offline',
      detailKey: 'admin.attention.sensorsOffline.detail',
      detail: '{offline} of {total} platform sensors are not online.',
      // The same figure as the headline strip: every sensor that is not online,
      // stale ones included.
      vars: {
        offline: p.platform_sensors.total - p.platform_sensors.online,
        total: p.platform_sensors.total,
      },
      href: `${PLATFORM_SENSORS_URL}?status=offline`,
      actionKey: 'admin.attention.seeSensors',
      action: 'View sensors',
    })
  }

  if (p.scan_runs_past_deadline > 0) {
    items.push({
      id: 'scan-runs-past-deadline',
      severity: 'warning',
      titleKey: 'admin.attention.runsPastDeadline.title',
      title: 'Scan runs past their deadline',
      detailKey: 'admin.attention.runsPastDeadline.detail',
      detail:
        '{count, plural, one {# run is} other {# runs are}} more than 10 minutes past their deadline: the timeout controller may be stopped.',
      vars: { count: p.scan_runs_past_deadline },
      href: '/health?tab=work#scan-runs-past-deadline',
      actionKey: 'admin.attention.seeWork',
      action: 'View stuck work',
    })
  }

  if (p.outbox_dead > 0) {
    items.push({
      id: 'outbox-dead',
      severity: 'warning',
      titleKey: 'admin.attention.outboxDead.title',
      title: 'Notifications gave up',
      detailKey: 'admin.attention.outboxDead.detail',
      detail:
        '{count, plural, one {# notification} other {# notifications}} failed every retry and were not delivered.',
      vars: { count: p.outbox_dead },
      href: '/health?tab=work#outbox-dead',
      actionKey: 'admin.attention.seeWork',
      action: 'View stuck work',
    })
  }

  const aiRefused = p.ai_automations_owner_refused ?? 0
  if (aiRefused > 0) {
    items.push({
      id: 'ai-automations-refused',
      severity: 'warning',
      titleKey: 'admin.attention.aiAutomations.title',
      title: 'Automations cannot ask the AI',
      detailKey: 'admin.attention.aiAutomations.detail',
      detail:
        '{count, plural, one {# live automation needs} other {# live automations need}} an owner with permission; an administrator of the organization fixes this on its page.',
      vars: { count: aiRefused },
      href: '/organizations?ai=refused',
      actionKey: 'admin.attention.seeOrganizations',
      action: 'View organizations',
    })
  }

  if (p.command_oldest_pending_seconds > STALE_COMMAND_SECONDS) {
    items.push({
      id: 'commands-waiting',
      severity: 'info',
      titleKey: 'admin.attention.commandsWaiting.title',
      title: 'Sensor jobs are waiting',
      detailKey: 'admin.attention.commandsWaiting.detail',
      detail:
        '{count, plural, one {# job} other {# jobs}} pending; the oldest has waited {minutes} minutes for a sensor.',
      vars: {
        count: p.commands_pending,
        minutes: Math.floor(p.command_oldest_pending_seconds / 60),
      },
      href: '/health?tab=work#commands-waiting',
      actionKey: 'admin.attention.seeWork',
      action: 'View stuck work',
    })
  }

  return items.sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity])
}

/** Background jobs that stopped or reported errors since the server started. */
export function buildJobAttention(
  controllers: AdminOperations['controllers'] | undefined
): AttentionItem[] {
  const failing = (controllers ?? []).filter(jobNeedsAttention)
  if (failing.length === 0) return []
  return [
    {
      id: 'jobs-failing',
      severity: 'warning',
      titleKey: 'admin.attention.jobsFailing.title',
      title: 'Background jobs need a look',
      detailKey: 'admin.attention.jobsFailing.detail',
      detail:
        '{count, plural, one {# job} other {# jobs}} stopped or reported errors since the server started.',
      vars: { count: failing.length },
      href: '/health?tab=jobs',
      actionKey: 'admin.attention.seeJobs',
      action: 'View jobs',
    },
  ]
}

/** Old leaked accounts that still hold fields in clear text: one line, one link. */
export function buildLeakedFieldsAttention(
  fields: { accounts: number } | undefined
): AttentionItem[] {
  if (!fields?.accounts) return []
  return [
    {
      id: 'leaked-clear-fields',
      severity: 'warning',
      titleKey: 'admin.attention.leakedFields.title',
      title: 'Old leaked accounts are not encrypted',
      detailKey: 'admin.attention.leakedFields.detail',
      detail:
        '{count, plural, one {# account holds} other {# accounts hold}} extra fields in clear text in the database.',
      vars: { count: fields.accounts },
      href: '/system/leaked-credentials#leaked-clear-fields',
      actionKey: 'admin.attention.seeEncrypt',
      action: 'See how to encrypt',
    },
  ]
}

/** The platform's vulnerability data is out of date: one line, one link. */
export function buildFeedAttention(freshness: { stale: boolean } | undefined): AttentionItem[] {
  if (!freshness?.stale) return []
  return [
    {
      id: 'feeds-stale',
      severity: 'warning',
      titleKey: 'admin.attention.feedsStale.title',
      title: 'Vulnerability data is out of date',
      detailKey: 'admin.attention.feedsStale.detail',
      detail: 'Users may not see new vulnerabilities.',
      href: '/system/vulnerability-data',
      actionKey: 'admin.attention.seeSources',
      action: 'View sources',
    },
  ]
}

/** No alert destination works: one line, one link. */
export function buildAlertAttention(
  destinations: { reached: boolean } | undefined
): AttentionItem[] {
  if (!destinations || destinations.reached) return []
  return [
    {
      id: 'alerts-unreached',
      severity: 'warning',
      titleKey: 'admin.attention.alertsUnreached.title',
      title: 'Alerts reach nobody',
      detailKey: 'admin.attention.alertsUnreached.detail',
      detail: 'Every alert destination is off or not working.',
      href: '/system/alerts',
      actionKey: 'admin.attention.fixAlerts',
      action: 'Fix alerts',
    },
  ]
}

/** Volume, backup and certificate levels: 1 warning, 2 critical. */
function levelSeverity(level: number): AttentionSeverity {
  return level >= 2 ? 'critical' : 'warning'
}

/**
 * The installation's own state (RFC-114 System page): services that are down,
 * volumes running out of space, a stale or failed backup, certificates close
 * to expiry, and a newer release. Without these the overview could look calm
 * while a volume was at 8% free. Everything links to the page that explains it.
 */
export function buildSystemAttention(
  sys: AdminSystem,
  platformSensorTotal?: number
): AttentionItem[] {
  const items: AttentionItem[] = []

  for (const svc of sys.services) {
    if (!svc.configured || svc.ok) continue
    if (svc.name === 'sensors') {
      // Not a service to restart: every connected sensor stopped reporting
      // (or the count could not be read).
      items.push({
        id: 'sensors-all-offline',
        severity: 'critical',
        titleKey: 'admin.attention.sensorsAllOffline.title',
        title: 'No sensor of any organization or the platform is online',
        detailKey: 'admin.attention.sensorsAllOffline.detail',
        detail:
          'Every sensor, of the organizations and of the platform, stopped reporting: scans and feeds wait until one is back.',
        // Without platform sensors their list is empty; the stuck work is
        // what an administrator can act on.
        ...(platformSensorTotal === 0
          ? {
              href: '/health?tab=work',
              actionKey: 'admin.attention.seeWork',
              action: 'View stuck work',
            }
          : {
              href: `${PLATFORM_SENSORS_URL}?status=offline`,
              actionKey: 'admin.attention.seeSensors',
              action: 'View sensors',
            }),
      })
      continue
    }
    if (svc.name === 'content_packs') {
      // Sensors keep what they hold: updates wait, scans do not.
      const missing = svc.code === 'missing_files'
      items.push({
        id: 'content-packs-files',
        severity: 'warning',
        titleKey: missing
          ? 'admin.attention.contentFiles.title'
          : 'admin.attention.contentFilesUnread.title',
        title: missing
          ? 'Files of content packs are missing'
          : 'The files of content packs could not be checked',
        detailKey: missing
          ? 'admin.attention.contentFiles.detail'
          : 'admin.attention.contentFilesUnread.detail',
        detail: missing
          ? '{count, plural, one {Sensors cannot fetch # pack} other {Sensors cannot fetch # packs}}. Upload the same content again, or restore the file storage from a backup.'
          : 'The platform does not know whether sensors can fetch every pack.',
        vars: { count: svc.detail ?? 0 },
        href: '/health',
        actionKey: 'admin.attention.inspect',
        action: 'Inspect',
      })
      continue
    }
    items.push({
      id: `service-down-${svc.name}`,
      severity: 'critical',
      titleKey: 'admin.attention.serviceDown.title',
      title: 'A service is not answering',
      detailKey: 'admin.attention.serviceDown.detail',
      detail: '{name} does not answer its health check.',
      vars: { name: svc.name },
      href: '/health#services',
      actionKey: 'admin.attention.seeServices',
      action: 'View services',
    })
  }

  // Volumes on one filesystem report the same free and total bytes: one item
  // naming them all, not one per mount.
  const byDisk = new Map<string, AdminSystem['storage']['volumes']>()
  for (const vol of sys.storage.volumes) {
    if (!vol.ok || vol.level < 1) continue
    const key = `${vol.total_bytes}:${vol.free_bytes}`
    byDisk.set(key, [...(byDisk.get(key) ?? []), vol])
  }
  for (const vols of byDisk.values()) {
    const vol = vols[0]
    items.push({
      id: `storage-${vols.map((v) => v.name).join('-')}`,
      severity: levelSeverity(Math.max(...vols.map((v) => v.level))),
      titleKey: 'admin.attention.storage.title',
      title: 'Disk space is running out',
      detailKey: 'admin.attention.storage.detail',
      detail: '{name}: {free} free ({percent}%). A full disk stops the database.',
      vars: {
        name: vols.map((v) => v.name).join(', '),
        free: formatBytes(vol.free_bytes),
        percent: Math.round(vol.free_ratio * 100),
      },
      named: [{ var: 'name', keyPrefix: 'admin.system.volume.', values: vols.map((v) => v.name) }],
      href: '/health#storage',
      actionKey: 'admin.attention.freeSpace',
      action: 'See how to free space',
    })
  }

  if (sys.backup.reported && sys.backup.level >= 1) {
    const hours = hoursAgo(sys.backup.age_seconds)
    items.push(
      sys.backup.last_failed
        ? {
            id: 'backup-failed',
            severity: 'critical',
            titleKey: 'admin.attention.backupFailed.title',
            title: 'The last backup failed',
            detailKey: 'admin.attention.backupFailed.detail',
            detail: 'Check the backup job on the host before data is at risk.',
            href: '/health#backup',
            actionKey: 'admin.attention.showCommand',
            action: 'Show the command',
          }
        : {
            id: 'backup-stale',
            severity: levelSeverity(sys.backup.level),
            titleKey: 'admin.attention.backupStale.title',
            title: 'The backup is out of date',
            detailKey: 'admin.attention.backupStale.detail',
            detail: 'The last successful backup finished {hours} hours ago.',
            vars: { hours: hours ?? '?' },
            href: '/health#backup',
            actionKey: 'admin.attention.showCommand',
            action: 'Show the command',
          }
    )
  } else if (!sys.backup.reported) {
    items.push({
      id: 'backup-unknown',
      severity: 'info',
      titleKey: 'admin.attention.backupUnknown.title',
      title: 'Backups are not reported',
      detailKey: 'admin.attention.backupUnknown.detail',
      detail: 'The console cannot tell whether this installation is backed up.',
      href: '/health#backup',
      actionKey: 'admin.attention.showCommand',
      action: 'Show the command',
    })
  }

  for (const cert of sys.certificates) {
    if (cert.level >= 1) {
      const days = daysLeft(cert.expires_in_seconds)
      items.push({
        id: `certificate-${cert.name}`,
        severity: levelSeverity(cert.level),
        titleKey: 'admin.attention.certificate.title',
        title: 'A certificate expires soon',
        detailKey: 'admin.attention.certificate.detail',
        detail: '{name} expires in {days} days.',
        vars: { name: cert.name, days: days ?? '?' },
        named: [{ var: 'name', keyPrefix: 'admin.system.cert.', values: [cert.name] }],
        href:
          cert.name === 'sensor-ca' ? '/system/keys-and-trust#sensor_ca' : '/health#certificates',
        actionKey: 'admin.attention.seeCertificate',
        action: 'View certificate',
      })
    }
  }

  const check = sys.version.check
  if (check?.update_available && check.latest) {
    const security = check.advisories > 0
    items.push({
      id: 'update-available',
      severity: security ? 'warning' : 'info',
      titleKey: security
        ? 'admin.attention.securityUpdate.title'
        : 'admin.attention.updateAvailable.title',
      title: security ? 'A security update is available' : 'A newer release is available',
      detailKey: security
        ? 'admin.attention.securityUpdate.detail'
        : 'admin.attention.updateAvailable.detail',
      detail: security
        ? 'Running {running}; {latest} fixes {count, plural, one {# advisory} other {# advisories}}.'
        : 'Running {running}; {latest} is out.',
      vars: { running: sys.version.running, latest: check.latest, count: check.advisories },
      href: '/system/software-updates',
      actionKey: 'admin.attention.review',
      action: 'Review',
    })
  }

  return items
}

/** Overview and system items together, most severe first. */
export function mergeAttention(...lists: AttentionItem[][]): AttentionItem[] {
  const all = lists.flat()
  // "No sensor is online" already says that sensors are offline: one row.
  const allOffline = all.some((i) => i.id === 'sensors-all-offline')
  return all
    .filter((i) => !(allOffline && i.id === 'platform-sensors-offline'))
    .sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity])
}
