import { describe, expect, it } from 'vitest'

import type { Sensor, SensorContent } from '@/lib/api/sensor-types'

import { sensorHealthChecks } from '../health-checks'
import { sensorHealthIssues, worstIssueSeverity } from '../health-issues'
import { TEST_SENSOR_KEY_PREFIX } from '@/test/sensor-keys'

const NOW = new Date('2026-10-02T08:10:00Z').getTime()

const base: Sensor = {
  id: 's1',
  tenant_id: 't',
  name: 'sensor-docker-01',
  type: 'worker',
  capabilities: [],
  effective: { tools: ['nuclei'], capabilities: [], max_concurrent_jobs: 5 },
  execution_mode: 'daemon',
  status: 'active',
  health: 'online',
  api_key_prefix: TEST_SENSOR_KEY_PREFIX,
  cpu_percent: 0,
  memory_percent: 0,
  max_concurrent_jobs: 5,
  current_jobs: 0,
  labels: {},
  config: {},
  metadata: {},
  total_findings: 0,
  total_scans: 0,
  error_count: 0,
  created_at: '2026-10-01T00:00:00Z',
  updated_at: '2026-10-01T00:00:00Z',
  last_seen_at: new Date(NOW - 5000).toISOString(),
  key_expires_at: null,
  version: 'v0.6.0',
}

const failed: SensorContent = {
  tool: 'nuclei',
  name: 'nuclei-templates',
  version: '',
  managed: true,
  stale: true,
  max_age_hours: 336,
  error:
    'resolve: checksums: Get "https://release-assets.githubusercontent.com/github-production-release-asset/253044228/35da6c58?sp=r&sv=2018-11-09&se=2026-10-02T09%3A01%3A49Z',
}

function issuesOf(s: Sensor) {
  const checks = sensorHealthChecks(s, {
    now: NOW,
    channel: {
      products: [
        { id: 'openctemio-sensor', latest_version: 'v0.6.0', min_version: 'v0.4.0', image: '' },
      ],
    },
    protocolV2Version: 'v0.5.0',
    protocolV1Sunset: '2027-04-01',
  })
  return sensorHealthIssues(s, checks, NOW)
}

describe('sensorHealthIssues', () => {
  it('never repeats the title as the start of its sentence (owner rule: say it once)', () => {
    const [revoked] = issuesOf({ ...base, status: 'revoked' } as Sensor)
    expect(revoked.title).toBe('Access revoked')
    // The check says "Access revoked. The sensor can no longer connect."
    expect(revoked.text).toBe('The sensor can no longer connect.')
  })

  it('says a sensor that stopped claiming takes no new jobs, why, and what to do', () => {
    const issues = issuesOf({
      ...base,
      state: 'degraded',
      health_reasons: [
        {
          code: 'stopped_claiming',
          severity: 'critical',
          message: 'The sensor stopped claiming new jobs because its local storage is full.',
        },
      ],
      local_store: {
        level: 'high',
        stop_claiming: true,
        reason: '9 % of the volume free, below 15 %',
        total_bytes: 0,
        disk_level: 'ok',
        reported_at: null,
      },
    })
    expect(issues[0]).toMatchObject({
      key: 'storage',
      severity: 'critical',
      title: 'Not taking new jobs: storage full',
    })
    expect(issues[0].text).toContain('9 % of the volume free, below 15 %')
    expect(issues[0].text).toContain('Free disk space on the sensor host')
    // The checklist covers it: no generic "Needs attention" fallback.
    expect(issues.some((i) => i.key.startsWith('reason:'))).toBe(false)
  })

  it('names the disk when the disk under the data directory is low', () => {
    const issues = issuesOf({
      ...base,
      state: 'degraded',
      local_store: {
        ...{
          level: 'high',
          stop_claiming: true,
          reason: '9 % of the volume free, below 15 %',
          total_bytes: 0,
          disk_level: 'ok',
          reported_at: null,
        },
        disk_level: 'low',
        reason: '',
      },
    })
    expect(issues[0].text).toBe(
      'Takes no new jobs: the disk under its data directory is almost full. Free disk space on the sensor host; it resumes on its own.'
    )
  })

  it('is empty for a healthy sensor', () => {
    expect(issuesOf(base)).toEqual([])
    expect(worstIssueSeverity([])).toBeNull()
  })

  it('names a failed content refresh in plain words and keeps the raw error aside', () => {
    const [issue, ...rest] = issuesOf({ ...base, state: 'degraded', content: [failed] })
    expect(rest).toEqual([])
    expect(issue).toMatchObject({
      key: 'content:nuclei-templates',
      severity: 'warning',
      title: 'Nuclei templates: refresh failed',
      text: 'None is installed yet, so scans cannot use it.',
      action: 'refresh_content',
    })
    expect(issue.error).toBe(failed.error)
    expect(issue.text).not.toContain('https://')
  })

  it('says scans keep the installed version when there is one', () => {
    const [issue] = issuesOf({ ...base, content: [{ ...failed, version: 'v10.4.9' }] })
    expect(issue.text).toBe('Scans keep using the installed v10.4.9.')
  })

  it('reports stale content against its limit', () => {
    const [issue] = issuesOf({
      ...base,
      content: [{ ...failed, error: '', version: 'v1', age_seconds: 20 * 86400 }],
    })
    expect(issue.title).toBe('Nuclei templates is out of date')
    expect(issue.text).toBe('20d old, over the 14d limit.')
  })

  it('asks a never connected sensor to be installed', () => {
    const [issue] = issuesOf({ ...base, last_seen_at: undefined })
    expect(issue).toMatchObject({ title: 'Not connected yet', action: 'install' })
  })

  it('does not ask a never connected sensor to upgrade for its tools', () => {
    // Its tools arrive with its first heartbeat: one problem, not two.
    const issues = issuesOf({
      ...base,
      effective: undefined,
      reported: undefined,
      last_seen_at: undefined,
    })
    expect(issues.map((i) => i.title)).toEqual(['Not connected yet'])
    expect(issues[0].text).toContain('install command')
  })

  it('puts an offline sensor first, with when it went quiet', () => {
    const lastSeen = new Date(NOW - 3600 * 1000).toISOString()
    const issues = issuesOf({
      ...base,
      last_seen_at: lastSeen,
      content: [failed],
    })
    expect(issues[0]).toMatchObject({
      title: 'No heartbeat',
      severity: 'critical',
      since: lastSeen,
    })
    expect(worstIssueSeverity(issues)).toBe('critical')
  })

  it('reports a disabled sensor as information', () => {
    const [issue] = issuesOf({ ...base, status: 'disabled' })
    expect(issue).toMatchObject({ title: 'Disabled', severity: 'info' })
  })

  it('falls back to the API reasons when the checklist finds nothing', () => {
    const issues = issuesOf({
      ...base,
      state: 'degraded',
      health_reasons: [{ code: 'something_new', severity: 'warning', message: 'Disk almost full' }],
    })
    expect(issues).toEqual([
      expect.objectContaining({ title: 'Needs attention', text: 'Disk almost full' }),
    ])
  })
})

describe('the heartbeat ladder (api RFC-035)', () => {
  it('a late sensor is a warning that still takes work, against its own deadline', () => {
    const s: Sensor = {
      ...base,
      state: 'late',
      health: 'late',
      last_seen_at: new Date(NOW - 50_000).toISOString(),
      heartbeat_due_at: new Date(NOW - 20_000).toISOString(),
      heartbeat_interval_seconds: 30,
    }
    const [issue] = issuesOf(s)
    expect(issue.title).toBe('Heartbeat late')
    expect(issue.severity).toBe('warning')
    expect(issue.text).toBe('Last heartbeat 50s ago, due 20s ago (every 30s). It still takes work.')
    expect(issue.since).toBe(s.last_seen_at)
  })

  it('a stale sensor is a warning that takes no new work', () => {
    const [issue] = issuesOf({
      ...base,
      state: 'stale',
      last_seen_at: new Date(NOW - 110_000).toISOString(),
    })
    expect(issue.title).toBe('Heartbeat well overdue')
    expect(issue.severity).toBe('warning')
    expect(issue.text).toContain('takes no new work')
  })
})
