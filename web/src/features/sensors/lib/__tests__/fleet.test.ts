import { describe, expect, it } from 'vitest'

import type { Sensor } from '@/lib/api/sensor-types'
import type { ScanZone } from '@/lib/api/scan-zone-types'

import {
  activeFilterCount,
  EMPTY_FLEET_FILTERS,
  filterSensors,
  groupSensors,
  summarizeFleet,
  type FleetFilters,
} from '../fleet'
import { TEST_SENSOR_KEY_PREFIX } from '@/test/sensor-keys'

const NOW = new Date('2026-10-02T12:00:00Z').getTime()
const ago = (s: number) => new Date(NOW - s * 1000).toISOString()

let seq = 0
function sensor(over: Partial<Sensor> = {}): Sensor {
  seq++
  const s: Sensor = {
    id: `s${seq}`,
    tenant_id: 't',
    name: `sensor-${seq}`,
    type: 'worker',
    capabilities: [],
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
    created_at: ago(86400),
    updated_at: ago(5),
    last_seen_at: ago(5),
    version: 'v0.4.2',
    ...over,
  }
  // The sensor reported nuclei unless the case says otherwise.
  return over.effective
    ? s
    : {
        ...s,
        effective: {
          tools: ['nuclei'],
          capabilities: [],
          max_concurrent_jobs: s.max_concurrent_jobs,
        },
      }
}

const fleet = () => {
  seq = 0
  return [
    sensor({
      name: 'dmz-scanner-01',
      state: 'degraded',
      current_jobs: 3,
      version: 'v0.4.0',
      health_reasons: [{ code: 'outbox_backlog', severity: 'warning', message: 'm' }],
      hostname: 'dmz-scan-01.corp.local',
      ip_address: '203.0.113.10',
    }),
    sensor({ name: 'k8s-scanner-a', current_jobs: 1, max_concurrent_jobs: 8 }),
    sensor({ name: 'k8s-scanner-b', last_seen_at: ago(240) }),
    sensor({ name: 'branch-hn-01', last_seen_at: ago(12 * 3600), version: 'v0.3.0' }),
    sensor({
      name: 'ci-runner',
      type: 'worker',
      execution_mode: 'standalone',
      last_seen_at: ago(3 * 3600),
    }),
    sensor({
      name: 'cloud-collector',
      type: 'collector',
      status: 'disabled',
      version: 'v0.4.1',
      effective: { tools: [], capabilities: [], max_concurrent_jobs: 5 },
    }),
  ]
}

const channel = {
  products: [
    { id: 'openctemio-sensor', latest_version: 'v0.4.2', min_version: 'v0.4.0', image: '' },
  ],
}

describe('summarizeFleet', () => {
  it('a sensor that stopped claiming needs attention (storage) and takes no jobs', () => {
    // The prod case of 2026-10-31: degraded, "Fleet health 1" and "Needs
    // attention 0, nothing to fix" at the same time.
    const full = sensor({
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
    const s = summarizeFleet([full], NOW, undefined, channel)
    expect(s.byState.degraded).toBe(1)
    expect(s.canTakeJobs).toBe(0)
    expect(s.jobSlots).toBe(0)
    expect(s.needsAttention).toBe(1)
    expect(s.attentionKinds).toEqual(['storage'])
  })

  it('counts a reason the page has no word for as needing attention', () => {
    const s = summarizeFleet(
      [
        sensor({
          state: 'degraded',
          health_reasons: [
            { code: 'future_reason', severity: 'warning', message: 'Something new.' },
          ],
        }),
      ],
      NOW,
      undefined,
      channel
    )
    expect(s.needsAttention).toBe(1)
    expect(s.attentionKinds).toEqual(['other'])
    expect(s.canTakeJobs).toBe(1)
  })

  it('counts the health strip from the same ladder the rows use', () => {
    const s = summarizeFleet(fleet(), NOW, undefined, channel)
    expect(s.total).toBe(6)
    expect(s.enabled).toBe(5)
    expect(s.canTakeJobs).toBe(2) // online + degraded long-running
    expect(s.byState.online).toBe(1)
    expect(s.byState.degraded).toBe(1)
    expect(s.byState.stale).toBe(1)
    expect(s.byState.offline).toBe(1)
    expect(s.byState.idle).toBe(1)
    expect(s.byState.disabled).toBe(1)
    expect(s.jobsRunning).toBe(4)
    expect(s.jobSlots).toBe(13)
  })

  it('counts a sensor with setup warnings or an unhardened posture as needing attention', () => {
    const s = summarizeFleet(
      [
        sensor({ config_health: 'attention' }),
        sensor({
          posture: {
            local_policy: 'absent_legacy',
            platform_pin: 'none',
            network_enforced: null,
            unhardened: ['policy_none'],
          },
        }),
        sensor(),
      ],
      NOW,
      undefined,
      channel
    )
    expect(s.needsAttention).toBe(2)
    expect(s.attentionKinds).toEqual(['preflight', 'posture'])
  })

  it('does not count sensors that follow the platform scope with no host policy', () => {
    const oneLine = () =>
      sensor({
        posture: {
          local_policy: 'absent_legacy',
          platform_pin: 'fingerprint',
          network_enforced: true,
          unhardened: [],
        },
      })
    const s = summarizeFleet([oneLine(), oneLine(), oneLine()], NOW, undefined, channel)
    expect(s.needsAttention).toBe(0)
    expect(s.attentionKinds).toEqual([])
  })

  it('needs attention: enabled sensors not connected, with a health reason or below the minimum', () => {
    const s = summarizeFleet(fleet(), NOW, undefined, channel)
    // dmz (outbox backlog), k8s-scanner-b (stale) and branch-hn-01 (offline,
    // v0.3.0 below v0.4.0). The idle one-shot sensor and the disabled
    // collector do not count.
    expect(s.needsAttention).toBe(3)
    expect(s.attentionKinds).toEqual(['backlog', 'offline', 'version'])
  })

  it('a sensor that never connected needs attention; a disabled one does not', () => {
    seq = 0
    const s = summarizeFleet(
      [
        sensor({ name: 'new', last_seen_at: undefined }),
        sensor({ name: 'off', status: 'disabled', last_seen_at: ago(12 * 3600) }),
      ],
      NOW,
      undefined,
      channel
    )
    expect(s.byState.never_connected).toBe(1)
    expect(s.needsAttention).toBe(1)
    expect(s.attentionKinds).toEqual(['offline'])
  })

  it('a failed or stale setup check (preflight) and a cloned identity count', () => {
    seq = 0
    const s = summarizeFleet(
      [
        sensor({
          health_reasons: [{ code: 'config_check_failed', severity: 'critical', message: 'm' }],
        }),
        sensor({
          health_reasons: [{ code: 'config_report_stale', severity: 'warning', message: 'm' }],
        }),
        sensor({
          health_reasons: [{ code: 'identity_cloned', severity: 'critical', message: 'm' }],
        }),
        sensor(),
      ],
      NOW,
      undefined,
      channel
    )
    expect(s.needsAttention).toBe(3)
    expect(s.attentionKinds).toEqual(['preflight', 'key'])
  })

  it('content reasons count as scanner-content attention (RFC-031)', () => {
    const f = fleet()
    f[1] = {
      ...f[1],
      health_reasons: [{ code: 'content_stale', severity: 'warning', message: 'm' }],
    }
    const s = summarizeFleet(f, NOW, undefined, channel)
    expect(s.needsAttention).toBe(4)
    expect(s.attentionKinds).toContain('content')
  })

  it('an SDK advisory (sdk_advisory) counts as SDK attention', () => {
    const f = fleet()
    f[1] = {
      ...f[1],
      health_reasons: [{ code: 'sdk_advisory', severity: 'warning', message: 'm' }],
    }
    const s = summarizeFleet(f, NOW, undefined, channel)
    expect(s.needsAttention).toBe(4)
    expect(s.attentionKinds).toContain('sdk')
  })

  it('updates: below latest, with the unsupported ones counted apart', () => {
    const s = summarizeFleet(fleet(), NOW, undefined, channel)
    expect(s.updates).toBe(3) // v0.4.0, v0.3.0, v0.4.1
    expect(s.unsupported).toBe(1)
  })

  it('zone coverage: zones with at least one sensor that can take jobs', () => {
    const f = fleet()
    const zones = [
      { id: 'z1', name: 'dmz', sensor_ids: [f[0].id] },
      { id: 'z2', name: 'branch-hanoi', sensor_ids: [f[3].id] },
      { id: 'z3', name: 'empty', sensor_ids: [] },
    ] as ScanZone[]
    const s = summarizeFleet(f, NOW, undefined, channel, zones)
    expect(s.zones).toEqual({
      total: 3,
      covered: 1,
      uncovered: ['branch-hanoi', 'empty'],
      late: [],
    })
  })

  it('names a zone whose only sensors are late', () => {
    const online = sensor()
    const late = sensor({ state: 'late' })
    const zones = [
      { id: 'z1', name: 'dmz', sensor_ids: [online.id, late.id] },
      { id: 'z2', name: 'branch-hanoi', sensor_ids: [late.id] },
    ] as ScanZone[]
    const s = summarizeFleet([online, late], NOW, undefined, channel, zones)
    // It still takes work, so the zone counts as covered.
    expect(s.zones).toEqual({ total: 2, covered: 2, uncovered: [], late: ['branch-hanoi'] })
  })
})

describe('filterSensors', () => {
  const run = (over: Partial<FleetFilters>) =>
    filterSensors(fleet(), { ...EMPTY_FLEET_FILTERS, ...over }, NOW, undefined, channel).map(
      (s) => s.name
    )

  it('no filter keeps everything', () => {
    expect(run({})).toHaveLength(6)
  })
  it('search matches name, host, IP, version and tools', () => {
    expect(run({ q: 'corp.local' })).toEqual(['dmz-scanner-01'])
    expect(run({ q: '203.0.113' })).toEqual(['dmz-scanner-01'])
    expect(run({ q: 'v0.3' })).toEqual(['branch-hn-01'])
    expect(run({ q: 'K8S' })).toEqual(['k8s-scanner-a', 'k8s-scanner-b'])
  })
  it('role replaces the old Scanners / Collectors tabs', () => {
    expect(run({ roles: ['collector'] })).toEqual(['cloud-collector'])
    expect(run({ roles: ['scanner'] })).toHaveLength(5)
  })
  it('state (several at once)', () => {
    expect(run({ states: ['stale', 'offline'] })).toEqual(['k8s-scanner-b', 'branch-hn-01'])
  })
  it('version status', () => {
    expect(run({ versions: ['unsupported'] })).toEqual(['branch-hn-01'])
  })
  it('the "needs attention" metric', () => {
    expect(run({ attention: true })).toEqual(['dmz-scanner-01', 'k8s-scanner-b', 'branch-hn-01'])
  })
  it('protocol (RFC-029 telemetry; unknown until the API reports it)', () => {
    const f = fleet()
    f[0].protocol = { version: 1, user_agent: 'sdk/0.6', seen_at: ago(5), deprecated: true }
    f[1].protocol = { version: 2, user_agent: 'sdk/0.8', seen_at: ago(5), deprecated: false }
    const names = (p: FleetFilters['protocols']) =>
      filterSensors(f, { ...EMPTY_FLEET_FILTERS, protocols: p }, NOW, undefined, channel).map(
        (s) => s.name
      )
    expect(names(['v1'])).toEqual(['dmz-scanner-01'])
    expect(names(['v2'])).toEqual(['k8s-scanner-a'])
    expect(names(['unknown'])).toHaveLength(4)
    const s = summarizeFleet(f, NOW, undefined, channel)
    expect(s.protocolV1).toBe(1)
    expect(s.hasProtocolInfo).toBe(true)
    expect(summarizeFleet(fleet(), NOW, undefined, channel).hasProtocolInfo).toBe(false)
  })

  it('the protocol v1 tile counts what the v1 filter shows, disabled sensors included', () => {
    const v1 = { version: 1, user_agent: 'sdk/0.6', seen_at: ago(5), deprecated: true }
    const f = [
      sensor({ name: 'on', protocol: v1 }),
      sensor({ name: 'off', status: 'disabled', protocol: v1 }),
      sensor({ name: 'gone', status: 'revoked', protocol: v1 }),
    ]
    const shown = filterSensors(
      f,
      { ...EMPTY_FLEET_FILTERS, protocols: ['v1'] },
      NOW,
      undefined,
      channel
    )
    expect(shown).toHaveLength(3)
    expect(summarizeFleet(f, NOW, undefined, channel).protocolV1).toBe(shown.length)
  })

  it('SDK version: the exact normalized version, or "unknown" when not reported', () => {
    const f = fleet()
    f[0].sdk_version = '0.9.0'
    f[1].sdk_version = 'v0.8.1'
    const names = (v: string[]) =>
      filterSensors(f, { ...EMPTY_FLEET_FILTERS, sdkVersions: v }, NOW, undefined, channel).map(
        (s) => s.name
      )
    expect(names(['v0.9.0'])).toEqual(['dmz-scanner-01'])
    expect(names(['v0.9.0', 'v0.8.1'])).toEqual(['dmz-scanner-01', 'k8s-scanner-a'])
    expect(names(['unknown'])).toHaveLength(4)
    expect(activeFilterCount({ ...EMPTY_FLEET_FILTERS, sdkVersions: ['v0.9.0', 'unknown'] })).toBe(
      2
    )
  })

  it('filters combine (AND across facets)', () => {
    expect(
      run({
        roles: ['scanner'],
        versions: ['update_available', 'unsupported'],
        states: ['offline'],
      })
    ).toEqual(['branch-hn-01'])
  })
})

describe('groupSensors', () => {
  it('none: one group', () => {
    const g = groupSensors(fleet(), 'none')
    expect(g).toHaveLength(1)
    expect(g[0].sensors).toHaveLength(6)
  })
  it('by role', () => {
    const g = groupSensors(fleet(), 'role')
    expect(g.map((x) => [x.label, x.sensors.length])).toEqual([
      ['Scanners', 5],
      ['Collectors', 1],
    ])
  })
  it('by version, newest first, unreported last', () => {
    const f = fleet()
    f.push(sensor({ name: 'nover', version: undefined }))
    const g = groupSensors(f, 'version')
    expect(g.map((x) => x.label)).toEqual(['v0.4.2', 'v0.4.1', 'v0.4.0', 'v0.3.0', 'Not reported'])
  })
  it('by zone: each sensor under its first zone, then "No zone"', () => {
    const f = fleet()
    const zones = [
      { id: 'z2', name: 'prod-k8s', sensor_ids: [f[1].id, f[2].id], ranges: ['10.40.0.0/16'] },
      { id: 'z1', name: 'dmz', sensor_ids: [f[0].id], ranges: ['203.0.113.0/24'] },
    ] as ScanZone[]
    const g = groupSensors(f, 'zone', zones)
    expect(g.map((x) => [x.label, x.sensors.map((s) => s.name)])).toEqual([
      ['dmz', ['dmz-scanner-01']],
      ['prod-k8s', ['k8s-scanner-a', 'k8s-scanner-b']],
      ['No zone', ['branch-hn-01', 'ci-runner', 'cloud-collector']],
    ])
    expect(g[0].zone?.ranges).toEqual(['203.0.113.0/24'])
  })
})

const pressed = (level: string, seconds: number, fresh = true) =>
  ({
    capacity: null,
    reported_at: ago(5),
    fresh,
    resources: { pressure: { level, level_seconds: seconds } },
  }) as unknown as Sensor['load']

describe('a host overloaded for ten minutes', () => {
  const kinds = (load: Sensor['load']) =>
    summarizeFleet([sensor({ load })], { now: NOW, channel: { products: [] } }).attentionKinds

  it('counts as needing attention', () => {
    expect(kinds(pressed('overloaded', 600))).toEqual(['overloaded'])
  })

  it('does not count a short spike, a busy host or an old report', () => {
    expect(kinds(pressed('overloaded', 599))).toEqual([])
    expect(kinds(pressed('elevated', 3600))).toEqual([])
    expect(kinds(pressed('overloaded', 3600, false))).toEqual([])
  })
})
