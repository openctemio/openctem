import { describe, expect, it } from 'vitest'
import {
  buildAlertAttention,
  buildAttention,
  buildFeedAttention,
  buildJobAttention,
  buildLeakedFieldsAttention,
  buildSystemAttention,
  mergeAttention,
  type AttentionItem,
} from '../lib/attention'
import type { AdminOverview, AdminSystem } from '../types'
import viAdmin from '@/lib/i18n/dictionaries/vi/admin.json'

/** An installation where everything that can be wrong is wrong. */
const overview = {
  organizations: { total: 2, without_owner: 2, without_owner_sample: [] },
  platform: {
    schema_known: true,
    schema_shipped: 9,
    schema_version: 9,
    schema_dirty: true,
    platform_sensors: { total: 4, online: 0, offline: 4 },
    scan_runs_past_deadline: 1,
    outbox_dead: 1,
    command_oldest_pending_seconds: 3600,
    commands_pending: 2,
    ai_automations_owner_refused: 1,
  },
  security: {
    break_glass_sign_ins_7d: 1,
    failed_admin_actions_24h: 1,
    break_glass_tests_overdue: 1,
    signup_bursts_24h: 1,
  },
  requests: {
    access_pending: 1,
    access_oldest_pending_seconds: 0,
    approvals_waiting: 1,
    approvals_oldest_pending_seconds: 0,
  },
} as unknown as AdminOverview

const system = (patch: Partial<AdminSystem> = {}): AdminSystem => ({
  services: [
    { name: 'redis', configured: true, ok: false, latency_ms: 0 },
    { name: 'sensors', configured: true, ok: false, latency_ms: 0 },
    {
      name: 'content_packs',
      configured: true,
      ok: false,
      latency_ms: 0,
      code: 'missing_files',
      detail: 2,
    },
  ],
  storage: {
    volumes: [
      {
        name: 'data',
        ok: true,
        total_bytes: 100,
        used_bytes: 95,
        free_bytes: 5,
        free_ratio: 0.05,
        level: 2,
      },
    ],
    database_bytes: 1,
    database_ok: true,
  },
  backup: { reported: false, level: 0 },
  certificates: [
    { name: 'sensor-ca', ok: true, expires_in_seconds: 86400, level: 2 },
    { name: 'edge', ok: true, expires_in_seconds: 86400, level: 2 },
  ],
  version: { running: 'v1.0.0' },
  level: 2,
  checked_at: '2026-10-18T00:00:00Z',
  ...patch,
})

const all = (): AttentionItem[] =>
  mergeAttention(
    buildAttention(overview, 'super_admin'),
    buildSystemAttention(system()),
    buildSystemAttention(
      system({ backup: { reported: true, level: 2, last_failed: true } })
    ).filter((i) => i.id === 'backup-failed'),
    buildSystemAttention(system({ backup: { reported: true, level: 1 } })).filter(
      (i) => i.id === 'backup-stale'
    ),
    buildJobAttention([{ name: 'x', running: false, errors_total: 0 }]),
    buildLeakedFieldsAttention({ accounts: 1 }),
    buildFeedAttention({ stale: true }),
    buildAlertAttention({ reached: false })
  )

const byId = (id: string) => all().find((i) => i.id === id)

describe('needs attention', () => {
  it('offers to view the sensor CA certificate, not to renew it', () => {
    expect(byId('certificate-sensor-ca')).toMatchObject({
      action: 'View certificate',
      actionKey: 'admin.attention.seeCertificate',
      href: '/system/keys-and-trust#sensor_ca',
    })
  })

  it('every item has a link and a verb that says what the link is for', () => {
    const vi = viAdmin as Record<string, string>
    for (const item of all()) {
      expect(item.href, item.id).toBeTruthy()
      expect(item.action, item.id).toBeTruthy()
      expect(item.action, item.id).not.toBe('Inspect')
      expect(vi[item.actionKey ?? ''], item.id).toBeTruthy()
      expect(vi[item.actionKey ?? ''], item.id).not.toBe('Kiểm tra')
    }
  })

  it('all sensors offline gives one row', () => {
    const ids = all().map((i) => i.id)
    expect(ids).toContain('sensors-all-offline')
    expect(ids).not.toContain('platform-sensors-offline')
  })

  it.each([
    ['schema-dirty', '/health#schema'],
    ['service-down-redis', '/health#services'],
    ['content-packs-files', '/health#services'],
    ['storage-data', '/health#storage'],
    ['backup-unknown', '/health#backup'],
    ['backup-failed', '/health#backup'],
    ['backup-stale', '/health#backup'],
    ['certificate-sensor-ca', '/system/keys-and-trust#sensor_ca'],
    ['certificate-edge', '/health#certificates'],
    ['sensors-all-offline', '/sensors?status=offline'],
    ['scan-runs-past-deadline', '/health?tab=work#scan-runs-past-deadline'],
    ['outbox-dead', '/health?tab=work#outbox-dead'],
    ['commands-waiting', '/health?tab=work#commands-waiting'],
    ['ai-automations-refused', '/organizations?ai=refused'],
    ['jobs-failing', '/health?tab=jobs'],
  ])('%s leads to %s', (id, href) => {
    expect(byId(id)?.href).toBe(href)
  })
})
