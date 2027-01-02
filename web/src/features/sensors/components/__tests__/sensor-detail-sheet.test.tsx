import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import type { Sensor, SensorCommand, SensorContent } from '@/lib/api/sensor-types'

const jobs = vi.hoisted(() => ({ list: [] as SensorCommand[] }))
const perms = vi.hoisted(() => ({ granted: new Set<string>() }))
// The rotate action reads the organization's identity policy.
vi.mock('@/lib/api/sensor-pairing-hooks', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api/sensor-pairing-hooks')>()),
  useSensorIdentityPolicy: () => ({ data: undefined }),
}))
vi.mock('@/lib/permissions', () => ({
  Permission: {
    SensorsWrite: 'sensors:write',
    SensorsDelete: 'sensors:delete',
    AuditRead: 'audit:read',
    CommandsRead: 'sensors:commands:read',
  },
  useHasPermission: (p: string) => perms.granted.has(p),
}))
// The phone drawer loads on demand in the app; these tests render it at once.
vi.mock('next/dynamic', async () => {
  const phone = await import('@/features/shared/components/detail-sheet-phone')
  const actual = await vi.importActual<typeof import('next/dynamic')>('next/dynamic')
  return {
    default: (loader: () => Promise<unknown>, options?: object) =>
      String(loader).includes('detail-sheet-phone')
        ? phone.PhoneDrawer
        : actual.default(loader as never, options as never),
  }
})

vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn() }) }))
const phone = vi.hoisted(() => ({ value: false }))
vi.mock('@/hooks/use-mobile', () => ({ useIsMobile: () => phone.value }))
const update = vi.hoisted(() => ({
  trigger: vi.fn(async () => ({})),
  position: vi.fn(async () => ({})),
}))
vi.mock('@/lib/api/sensor-hooks', () => ({
  SENSOR_REFRESH_MS: 15000,
  useSensor: () => ({ data: undefined }),
  useUpdateSensor: () => ({ trigger: update.trigger, isMutating: false }),
  invalidateSensorsCache: vi.fn(async () => undefined),
  setSensorPosition: update.position,
  useSensorCommands: () => ({ data: { data: jobs.list }, isLoading: false }),
  useSensorHeartbeatHistory: () => ({ data: undefined }),
  useSensorConfigReport: () => ({
    data: {
      state: 'reported',
      stale: false,
      health: 'blocked',
      truncated: false,
      counts: { fail: 1 },
      checks: [
        {
          id: 'platform.tls',
          group: 'platform',
          status: 'fail',
          severity: 'critical',
          code: 'ca_file_unreadable',
          known: true,
          title: 'The CA file cannot be read',
        },
      ],
      settings: [],
    },
    error: undefined,
    isLoading: false,
    mutate: vi.fn(),
  }),
}))
const content = vi.hoisted(() => ({ refreshSensorContent: vi.fn(), refreshFleetContent: vi.fn() }))
vi.mock('@/lib/api/sensor-content-hooks', () => content)
vi.mock('sonner', () => ({ toast: { success: vi.fn(), info: vi.fn(), error: vi.fn() } }))
vi.mock('@/features/scan-zones', () => ({ SensorZonesSection: () => null }))
vi.mock('@/features/proxy-pools', () => ({ SensorNetworkPathSection: () => null }))
vi.mock('@/lib/api/tool-hooks', () => ({ useToolAvailability: () => ({ data: undefined }) }))
// The grant panel has its own tests (sensor-grant-section.test.tsx).
vi.mock('../sensor-grant-section', () => ({ SensorGrantSection: () => null }))
vi.mock('../sensor-readiness', () => ({
  SensorReadinessChecklist: ({ sensorId }: { sensorId: string }) => (
    <div data-testid="readiness-stub">{sensorId}</div>
  ),
}))
vi.mock('../sensor-activity', () => ({
  SensorRecentActivity: () => <p>recent activity</p>,
}))
vi.mock('../sensor-install-snippets', () => ({
  SensorInstallSnippets: ({ sensorId }: { sensorId: string }) => <p>snippets for {sensorId}</p>,
}))

import { SensorDetailSheet } from '../sensor-detail-sheet'
import { TEST_SENSOR_KEY_PREFIX } from '@/test/sensor-keys'

// Radix Tooltip measures itself; jsdom has no ResizeObserver.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

const now = Date.now()
const sensor: Sensor = {
  id: 's1',
  tenant_id: 't',
  name: 'k8s-scanner-a',
  type: 'worker',
  capabilities: [],
  effective: { tools: ['nuclei'], capabilities: [], max_concurrent_jobs: 8 },
  execution_mode: 'daemon',
  status: 'active',
  health: 'online',
  api_key_prefix: TEST_SENSOR_KEY_PREFIX,
  cpu_percent: 0,
  memory_percent: 0,
  max_concurrent_jobs: 8,
  current_jobs: 1,
  labels: { env: 'prod' },
  config: {},
  metadata: {},
  total_findings: 1034,
  total_scans: 212,
  error_count: 0,
  created_at: new Date(now - 86400000).toISOString(),
  updated_at: new Date(now).toISOString(),
  last_seen_at: new Date(now - 4000).toISOString(),
  started_at: new Date(now - 3 * 3600 * 1000).toISOString(),
  version: 'v0.4.2',
  hostname: 'sensor-7d9f-a',
  ip_address: '10.40.3.17',
  key_expires_at: new Date(now + 6 * 86400000).toISOString(),
  protocol: {
    version: 1,
    user_agent: 'openctem-sdk-go/0.6.0',
    seen_at: new Date(now).toISOString(),
    deprecated: true,
  },
}

/** A healthy, current sensor: no issue to call out. */
const healthy: Sensor = {
  ...sensor,
  key_expires_at: null,
  protocol: { version: 2, user_agent: 'openctemio-sensor/0.6.0', seen_at: '', deprecated: false },
  outbox: {
    pending_count: 0,
    pending_bytes: 0,
    oldest_age_seconds: 0,
    dead_letter_count: 0,
    evicted_count: 0,
    reported_at: new Date(now).toISOString(),
  },
}

const failedNuclei: SensorContent = {
  tool: 'nuclei',
  name: 'nuclei-templates',
  version: '',
  managed: true,
  stale: true,
  max_age_hours: 336,
  error:
    'resolve: checksums: Get "https://release-assets.githubusercontent.com/github-production-release-asset/253044228/35da6c58?sp=r&sv=2018-11-09',
}

function open(extra: Partial<React.ComponentProps<typeof SensorDetailSheet>> = {}) {
  const handlers = {
    onOpenChange: vi.fn(),
    onEdit: vi.fn(),
    onRegenerateKey: vi.fn(),
    onDelete: vi.fn(),
    onDeactivate: vi.fn(),
    onRevoke: vi.fn(),
  }
  render(
    <SensorDetailSheet
      sensor={sensor}
      open
      channel={{
        products: [
          { id: 'openctemio-sensor', latest_version: 'v0.4.2', min_version: 'v0.4.0', image: '' },
        ],
      }}
      {...handlers}
      {...extra}
    />
  )
  return handlers
}

/** The header's subline, as a screen reader and a copy read it. */
function subline(): string {
  const header = document.querySelector('[data-slot="detail-header"]') as HTMLElement
  return (header.querySelector('[data-slot="meta-line"]') as HTMLElement).textContent ?? ''
}

describe('SensorDetailSheet', () => {
  beforeEach(() => {
    perms.granted.clear()
    vi.clearAllMocks()
  })

  it('has four tabs (activity is a panel, not a tab) and the health checklist one click away', async () => {
    open()
    const dialog = screen.getByRole('dialog')
    expect(
      within(dialog)
        .getAllByRole('tab')
        .map((t) => t.textContent)
    ).toEqual(['Overview', 'Jobs', 'Manifest', 'Config'])
    expect(screen.queryByRole('list', { name: 'Health' })).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: /Health checks/ }))
    const health = screen.getByRole('list', { name: 'Health' })
    expect(within(health).getByText('Heartbeat')).toBeInTheDocument()
    expect(within(health).getByText(/Expires in 6 days/)).toBeInTheDocument()
    expect(within(health).getByText(/v0.4.2, the latest release/)).toBeInTheDocument()
  })

  describe('where the sensor stands', () => {
    it('says Not known for an existing sensor and asks without choosing an answer', async () => {
      perms.granted.add('sensors:write')
      open()
      expect(screen.getByText('Not known')).toBeInTheDocument()
      await userEvent.click(screen.getByRole('button', { name: 'Set where it stands' }))
      const question = await screen.findByRole('radiogroup', {
        name: 'Where does this sensor stand?',
      })
      for (const r of within(question).getAllByRole('radio')) expect(r).not.toBeChecked()
      const save = screen.getByRole('button', { name: 'Save' })
      expect(save).toBeDisabled()
      await userEvent.click(within(question).getByRole('radio', { name: 'Inside the network' }))
      await userEvent.click(save)
      expect(update.position).toHaveBeenCalledWith(sensor.id, 'inside')
    })

    it('shows the answer, and no way to change it without the permission', () => {
      open({ sensor: { ...sensor, position: 'outside' } })
      expect(screen.getByText('On the internet')).toBeInTheDocument()
      expect(screen.queryByRole('button', { name: 'Set where it stands' })).toBeNull()
      expect(screen.queryByRole('button', { name: 'Change' })).toBeNull()
    })
  })

  it('explains a legacy rda_ key next to the key', () => {
    open({ sensor: { ...sensor, legacy_key: true } })
    expect(screen.getByText('legacy key')).toBeInTheDocument()
    expect(screen.getByText(/renews automatically to the new octs_ format/)).toBeInTheDocument()
  })

  it('no legacy note for an octs_ key', () => {
    open({ sensor: { ...sensor, legacy_key: false } })
    expect(screen.queryByText('legacy key')).toBeNull()
  })

  describe('health callout', () => {
    it('says why a degraded sensor is degraded, in plain words, with the fix', async () => {
      perms.granted.add('sensors:write')
      open({
        sensor: {
          ...healthy,
          state: 'degraded',
          content: [failedNuclei],
          content_refresh_supported: true,
        },
      })
      const callout = screen.getByRole('region', { name: 'Health' })
      expect(within(callout).getByText('Nuclei templates: refresh failed')).toBeInTheDocument()
      expect(within(callout).getByText(/None is installed yet/)).toBeInTheDocument()
      // The signed download URL is not in the sentence; the raw error is folded away.
      expect(within(callout).getByText('Show the error')).toBeInTheDocument()
      // The raw error keeps scheme, host and path; the signed query string is dropped.
      expect(callout.textContent).toContain('/35da6c58?…')
      expect(callout.textContent).not.toContain('sv=2018')
      content.refreshSensorContent.mockResolvedValueOnce({
        command_id: 'c',
        already_pending: false,
      })
      await userEvent.click(within(callout).getByRole('button', { name: /Refresh content/ }))
      expect(content.refreshSensorContent).toHaveBeenCalledWith('s1')
      expect(within(callout).getByRole('button', { name: /View activity/ })).toBeInTheDocument()
    })

    it('a member does not get Refresh content in the callout', () => {
      open({
        sensor: { ...healthy, content: [failedNuclei], content_refresh_supported: true },
      })
      const callout = screen.getByRole('region', { name: 'Health' })
      expect(within(callout).queryByRole('button', { name: /Refresh content/ })).toBeNull()
    })

    it('lists every problem when there are several', () => {
      open()
      const callout = screen.getByRole('region', { name: 'Health' })
      expect(within(callout).getByText('2 problems need attention')).toBeInTheDocument()
      expect(within(callout).getByText('API key expires soon')).toBeInTheDocument()
      expect(within(callout).getByText('Protocol v1 is deprecated')).toBeInTheDocument()
    })

    it('tells a never connected sensor to install, with the install command', async () => {
      open({ sensor: { ...healthy, last_seen_at: undefined, started_at: null } })
      const callout = screen.getByRole('region', { name: 'Health' })
      expect(within(callout).getByText('Not connected yet')).toBeInTheDocument()
      await userEvent.click(within(callout).getByRole('button', { name: 'Install command' }))
      expect(screen.getByText('snippets for s1')).toBeInTheDocument()
    })

    it('shows no callout for a healthy sensor, just the passing checks', () => {
      open({ sensor: healthy })
      expect(screen.queryByRole('region', { name: 'Health' })).toBeNull()
      expect(screen.getByRole('button', { name: /All \d+ health checks passing/ })).toBeVisible()
    })
  })

  describe('header', () => {
    it('leaves the host name out of the subline when it is the sensor name', () => {
      open({ sensor: { ...healthy, name: 'sensor-docker-01', hostname: 'sensor-docker-01' } })
      expect(subline()).toBe('Scanner, Long-running, 10.40.3.17')
    })

    it('compares host and name trimmed and case-insensitively, everywhere', () => {
      open({ sensor: { ...healthy, name: 'Sensor-Docker-01', hostname: ' sensor-docker-01 ' } })
      expect(subline()).toBe('Scanner, Long-running, 10.40.3.17')
      expect(screen.queryByText('Host name')).toBeNull()
    })

    it('shows a host name that differs from the name, in the body without mono', () => {
      open({ sensor: healthy })
      expect(subline()).toBe('Scanner, Long-running, sensor-7d9f-a, 10.40.3.17')
      const host = screen.getByText('Host name').nextElementSibling as HTMLElement
      expect(host.textContent).toBe('sensor-7d9f-a')
      expect(host.innerHTML).not.toContain('font-mono')
    })

    it('an admin gets Edit and Install command; Rotate key and the rest are in the menu', async () => {
      perms.granted.add('sensors:write').add('sensors:delete')
      const h = open({ sensor: healthy })
      const header = document.querySelector('[data-slot="detail-header"]') as HTMLElement
      expect(within(header).getByRole('button', { name: 'Edit' })).toBeInTheDocument()
      expect(within(header).getByRole('button', { name: 'Install command' })).toBeInTheDocument()
      expect(within(header).queryByRole('button', { name: 'Rotate key' })).toBeNull()
      await userEvent.click(screen.getByRole('button', { name: 'More actions' }))
      await userEvent.click(await screen.findByRole('menuitem', { name: /Rotate key/ }))
      expect(h.onRegenerateKey).toHaveBeenCalledWith(expect.objectContaining({ id: 's1' }))
    })

    it('the menu holds Pause and Remove, and no delete for a sensor in use', async () => {
      perms.granted.add('sensors:write').add('sensors:delete')
      const h = open()
      await userEvent.click(screen.getByRole('button', { name: 'More actions' }))
      expect(await screen.findByRole('menuitem', { name: /Pause…/ })).toBeInTheDocument()
      expect(screen.queryByRole('menuitem', { name: /Delete/ })).toBeNull()
      await userEvent.click(screen.getByRole('menuitem', { name: /Remove…/ }))
      expect(h.onRevoke).toHaveBeenCalledWith(expect.objectContaining({ id: 's1' }))
    })

    it('a paused sensor says until when, who and why, and offers Resume', async () => {
      perms.granted.add('sensors:write')
      const onActivate = vi.fn()
      open({
        sensor: {
          ...healthy,
          paused_at: new Date(now).toISOString(),
          paused_until: '2099-11-02T09:00:00Z',
          paused_by_name: 'Sam Doe',
          pause_reason: 'Disk swap',
        },
        onActivate,
      })
      expect(screen.getByText(/Paused until .*2099/)).toBeInTheDocument()
      expect(screen.getByText(/Sam Doe/)).toBeInTheDocument()
      expect(screen.getByText('Disk swap')).toBeInTheDocument()
      await userEvent.click(screen.getByRole('button', { name: 'More actions' }))
      expect(screen.queryByRole('menuitem', { name: /Pause…/ })).toBeNull()
      await userEvent.click(await screen.findByRole('menuitem', { name: /Resume/ }))
      expect(onActivate).toHaveBeenCalled()
    })

    it('a removed sensor can be deleted for good, and nothing else', async () => {
      perms.granted.add('sensors:write').add('sensors:delete')
      const h = open({ sensor: { ...healthy, status: 'revoked' } })
      await userEvent.click(screen.getByRole('button', { name: 'More actions' }))
      expect(screen.queryByRole('menuitem', { name: /Remove…|Pause…/ })).toBeNull()
      await userEvent.click(await screen.findByRole('menuitem', { name: /Delete for good…/ }))
      expect(h.onDelete).toHaveBeenCalledWith(expect.objectContaining({ id: 's1' }))
    })

    it('the expiring key can be rotated from the callout', async () => {
      perms.granted.add('sensors:write')
      const h = open()
      const callout = screen.getByRole('region', { name: 'Health' })
      await userEvent.click(within(callout).getByRole('button', { name: 'Rotate key' }))
      expect(h.onRegenerateKey).toHaveBeenCalled()
    })

    it('a member sees a lock hint, no key or lifecycle actions, and never a plan message', () => {
      open()
      expect(screen.getByText('Editing, keys and pausing need an admin')).toBeInTheDocument()
      expect(screen.queryByRole('button', { name: 'More actions' })).toBeNull()
      expect(screen.queryByRole('button', { name: 'Edit' })).toBeNull()
      expect(screen.queryByRole('button', { name: 'Rotate key' })).toBeNull()
      expect(screen.queryByText(/plan/i)).toBeNull()
    })
  })

  describe('stat strip', () => {
    it('shows jobs over slots, the heartbeat, the uptime and the scans', () => {
      open({ sensor: healthy })
      const stats = screen.getByLabelText('Key numbers')
      expect(within(stats).getByText('Jobs running')).toBeInTheDocument()
      expect(within(stats).getByText('/ 8')).toBeInTheDocument()
      expect(within(stats).getByRole('meter', { name: 'Job slots in use' })).toHaveAttribute(
        'aria-valuenow',
        '1'
      )
      expect(within(stats).getByText('Last heartbeat')).toBeInTheDocument()
      expect(within(stats).getByText('Up for')).toBeInTheDocument()
      expect(within(stats).getByText('3h')).toBeInTheDocument()
      expect(within(stats).getByText('212')).toBeInTheDocument()
      expect(within(stats).getByText('1,034 findings')).toBeInTheDocument()
    })

    it('opens the findings it reported from the findings count, not from a bare line', () => {
      open({ sensor: healthy })
      const stats = screen.getByLabelText('Key numbers')
      const link = within(stats).getByRole('link', { name: '1,034 findings' })
      expect(link).toHaveTextContent('1,034 findings')
      // The name is the visible text (WCAG 2.5.3); the longer wording is a tooltip.
      expect(link).not.toHaveAttribute('aria-label')
      expect(link).toHaveAttribute('title', 'Findings this sensor reported')
      expect(link.getAttribute('href')).toContain('seen_by_sensor_id=')
      // One link only: no line under the figures that reads like a heading.
      expect(screen.getAllByTestId('sensor-reported-findings')).toHaveLength(1)
    })

    it('leaves out the numbers a never connected sensor does not have', () => {
      open({ sensor: { ...healthy, last_seen_at: undefined, started_at: null } })
      const stats = screen.getByLabelText('Key numbers')
      expect(within(stats).queryByText('Last heartbeat')).toBeNull()
      expect(within(stats).queryByText('Up for')).toBeNull()
      expect(within(stats).getByText('Not taking jobs')).toBeInTheDocument()
    })

    it('says how many slots are free, as dispatch counts them', () => {
      open({ sensor: { ...healthy, current_jobs: 2, available_slots: 6 } })
      const stats = screen.getByLabelText('Key numbers')
      expect(within(stats).getByText('/ 8')).toBeInTheDocument()
      expect(within(stats).getByText('6 slots free')).toBeInTheDocument()
    })

    it('a host under pressure: fewer free slots than capacity minus running, and why', () => {
      open({
        sensor: {
          ...healthy,
          current_jobs: 2,
          available_slots: 1,
          load: {
            capacity: { slots_total: 8, slots_free: 6, active_jobs: 2 },
            resources: {
              pressure: {
                level: 'elevated',
                reasons: ['cpu'],
                level_seconds: 60,
                psi: true,
                cpu_some_avg10: 40,
                mem_some_avg10: 0,
                mem_full_avg10: 0,
                io_some_avg10: 0,
                io_full_avg10: 0,
                load_per_cpu: 1.2,
                fd_used_pct: 1,
                host_cpu_busy_pct: 95,
                foreign_cpu_pct: 60,
                noisy_neighbor: true,
              },
            },
            reported_at: new Date().toISOString(),
            fresh: true,
          },
        },
      })
      const stats = screen.getByLabelText('Key numbers')
      expect(within(stats).getByText('1 slot free, host busy')).toBeInTheDocument()
    })

    it('more jobs than the capacity it reports now is said as over capacity, never "0 slots free"', () => {
      // The prod case: the sensor holds 2 jobs, then sizes its slots to 1
      // because its host got busier.
      open({
        sensor: {
          ...healthy,
          effective: { tools: ['nuclei'], capabilities: [], max_concurrent_jobs: 1 },
          current_jobs: 2,
          available_slots: 0,
        },
      })
      const stats = screen.getByLabelText('Key numbers')
      expect(within(stats).getByText('/ 1')).toBeInTheDocument()
      expect(within(stats).getByText('Over capacity by 1, no new jobs')).toBeInTheDocument()
      expect(within(stats).queryByText(/slots free/)).toBeNull()
      // The meter fills to the jobs held, not past its end.
      const meter = within(stats).getByRole('meter', { name: 'Job slots in use' })
      expect(meter).toHaveAttribute('aria-valuenow', '2')
      expect(meter).toHaveAttribute('aria-valuemax', '2')
      expect(within(stats).getByTitle(/now fits 1\./)).toBeInTheDocument()
    })

    it('a CI sensor has no job slots', () => {
      open({
        sensor: { ...healthy, type: 'worker', execution_mode: 'standalone' },
      })
      const stats = screen.getByLabelText('Key numbers')
      expect(within(stats).queryByText('Jobs running')).toBeNull()
      expect(within(stats).getByText('Last run')).toBeInTheDocument()
    })
  })

  it('shows the reported tools with versions, missing ones, and the capacity explained', () => {
    open({
      sensor: {
        ...sensor,
        reported: {
          tools: [
            { name: 'semgrep', version: '1.90.0', installed: true },
            { name: 'nuclei', installed: false },
          ],
          capabilities: ['semgrep', 'sast'],
          max_concurrent_jobs: 3,
          os: 'linux',
          arch: 'amd64',
          reported_at: new Date(now).toISOString(),
        },
        effective: {
          tools: ['semgrep'],
          capabilities: ['semgrep', 'sast'],
          max_concurrent_jobs: 3,
        },
      },
    })
    const tools = screen.getByRole('list', { name: 'Tools' })
    expect(within(tools).getByText('1.90.0')).toBeInTheDocument()
    expect(within(tools).getByText('not installed')).toBeInTheDocument()
    expect(screen.getByText('linux/amd64')).toBeInTheDocument()
    expect(screen.getByText('3 at once')).toBeInTheDocument()
    expect(screen.getByText('operator cap 3, your limit 8')).toBeInTheDocument()
  })

  it('a sensor that has not reported its tools: the health callout says so', () => {
    open({
      sensor: {
        ...sensor,
        reported: null,
        effective: { tools: [], capabilities: [], max_concurrent_jobs: 8 },
      },
    })
    const callout = screen.getByRole('region', { name: 'Health' })
    expect(within(callout).getByText('Tools not reported')).toBeInTheDocument()
  })

  it('no tool limit on the sensor: every installed reported tool is ready, no Allow button', () => {
    perms.granted.add('sensors:write')
    open({
      sensor: {
        ...sensor,
        reported: {
          tools: [
            { name: 'nuclei', version: '3.4.2', installed: true },
            { name: 'trivy', version: '0.58.1', installed: true },
          ],
          capabilities: ['dast', 'sca'],
          max_concurrent_jobs: 4,
          reported_at: new Date(now).toISOString(),
        },
        effective: {
          tools: ['nuclei', 'trivy'],
          capabilities: ['dast', 'sca'],
          max_concurrent_jobs: 4,
        },
      },
    })
    expect(screen.queryByText(/is installed but not allowed/)).toBeNull()
    expect(screen.queryByRole('button', { name: /^Allow / })).toBeNull()
  })

  it('shows what each tool serves and the slots it can run now (RFC-033)', () => {
    open({
      sensor: {
        ...sensor,
        max_concurrent_jobs: 5,
        reported: {
          tools: [
            {
              name: 'nuclei',
              kind: 'scanner',
              version: 'v3.11.1',
              installed: true,
              capabilities: ['dast', 'validate:nuclei'],
            },
            { name: 'semgrep', kind: 'scanner', version: '1.179.0', installed: true },
          ],
          capabilities: ['nuclei', 'dast', 'validate:nuclei', 'semgrep', 'sast'],
          max_concurrent_jobs: 64,
          reported_at: new Date(now).toISOString(),
        },
        effective: {
          tools: ['nuclei', 'semgrep'],
          capabilities: ['nuclei', 'dast', 'validate:nuclei', 'semgrep', 'sast'],
          max_concurrent_jobs: 4,
        },
        load: {
          capacity: { slots_total: 4, slots_free: 4, active_jobs: 0 },
          reported_at: new Date(now).toISOString(),
          fresh: true,
        },
      },
    })
    const tools = screen.getByRole('list', { name: 'Tools' })
    expect(within(tools).getByLabelText('Serves dast, validate:nuclei')).toHaveTextContent(
      'dast, validate:nuclei'
    )
    expect(within(tools).queryByLabelText(/^Serves .*sast/)).toBeNull()
    expect(screen.getByText('4 at once')).toBeInTheDocument()
    expect(
      screen.getByText('Runs 4 at once now, operator cap 64, your limit 5')
    ).toBeInTheDocument()
  })

  it('says it gets no scans when the sensor has not reported its tools', () => {
    open()
    expect(
      screen.getByText(/It has not reported its tools yet, so it gets no scans/)
    ).toBeInTheDocument()
    expect(screen.getByText('your limit 8; the sensor reports none')).toBeInTheDocument()
  })

  it('shows protocol v1 as deprecated with the upgrade deadline', () => {
    open()
    expect(screen.getByText('Upgrade to v0.5.0 before 2027-04-01')).toBeInTheDocument()
    expect(screen.getByLabelText('Protocol v1, openctem-sdk-go/0.6.0')).toBeInTheDocument()
    expect(screen.getAllByText('v1, deprecated').length).toBeGreaterThanOrEqual(1)
  })

  it('shows the transport of the last heartbeat and why it is not gRPC', () => {
    open({
      sensor: {
        ...sensor,
        protocol: {
          version: 3,
          user_agent: 'openctem-sdk-go/0.30.0',
          seen_at: '',
          deprecated: false,
          binding: 'https',
          fallback_reason: 'http2_refused',
        },
      },
    })
    const line = screen.getByTestId('sensor-transport')
    expect(line).toHaveTextContent('Transport: HTTPS')
    expect(screen.getByTestId('sensor-transport-reason')).toHaveTextContent(
      'Something on the network path speaks only HTTP/1.1.'
    )
    expect(line.textContent).not.toMatch(/\u00b7/)
    expect(line).not.toHaveTextContent('fallback')
    expect(line).not.toHaveTextContent('http2_refused')
  })

  it('explains a platform that did not answer, with the code in the tooltip', async () => {
    open({
      sensor: {
        ...sensor,
        protocol: {
          version: 3,
          user_agent: 'openctem-sdk-go/0.31.0',
          seen_at: '',
          deprecated: false,
          binding: 'grpc',
          fallback_reason: 'platform_unreachable',
        },
      },
    })
    const reason = screen.getByTestId('sensor-transport-reason')
    expect(screen.getByTestId('sensor-transport')).toHaveTextContent('Transport: gRPC, mutual TLS')
    expect(reason).toHaveTextContent('The platform did not answer the last check')
    await userEvent.hover(reason)
    expect(await screen.findByRole('tooltip')).toHaveTextContent(
      'Reason code: platform_unreachable'
    )
  })

  it('shows an unknown reason in plain words, not the bare code', () => {
    open({
      sensor: {
        ...sensor,
        protocol: {
          version: 3,
          user_agent: '',
          seen_at: '',
          deprecated: false,
          binding: 'https',
          fallback_reason: 'something_new',
        },
      },
    })
    expect(screen.getByTestId('sensor-transport-reason')).toHaveTextContent(
      'The sensor reported another reason.'
    )
  })

  it('shows no transport line before the platform recorded one', () => {
    open()
    expect(screen.queryByTestId('sensor-transport')).not.toBeInTheDocument()
  })

  it('opens as a bottom sheet on a phone', () => {
    phone.value = true
    open()
    expect(screen.getByRole('dialog').className).toContain('rounded-t-2xl')
    phone.value = false
  })

  it('the identity section shows the sensor and SDK versions with an SDK warning', () => {
    open({
      sensor: {
        ...sensor,
        sdk_name: 'openctem-sdk-go',
        sdk_version: 'v0.8.0',
        sdk_status: 'advisory',
        sensor_commit: 'abc1234',
      },
    })
    const cell = screen.getByTitle(/Commit: abc1234/)
    expect(cell.querySelector('[data-slot="sensor-version"]')?.textContent).toBe('v0.4.2')
    expect(cell.querySelector('[data-slot="sdk-version"]')?.textContent).toBe('SDK v0.8.0')
    expect(screen.getByText('SDK advisory')).toBeInTheDocument()
    expect(screen.getByText('recent activity')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /^Copy sensor ID / })).toBeInTheDocument()
  })

  it('keeps a pseudo-version SDK out of the Version field; More details has it whole', async () => {
    const pseudo = 'v0.37.1-0.20261025003926-6373f2417870'
    open({ sensor: { ...sensor, sdk_name: 'openctem-sdk-go', sdk_version: pseudo } })
    // The Version field shows the release only: the 40-character string used
    // to run over the next column.
    const version = screen.getByText('Version').nextElementSibling as HTMLElement
    expect(version.textContent).toContain('v0.4.2')
    expect(version.textContent).not.toContain(pseudo)
    await userEvent.click(screen.getByText('More details'))
    const sdk = screen.getByText('SDK', { selector: 'dt' }).nextElementSibling as HTMLElement
    expect(sdk).toHaveTextContent('v0.37.1 pre-release')
    expect(sdk).toHaveTextContent(pseudo)
  })

  it('explains Unhardened: the tag is a button naming the gaps', () => {
    open({
      sensor: {
        ...sensor,
        posture: {
          local_policy: 'unknown',
          platform_pin: 'none',
          network_enforced: null,
          unhardened: ['policy_none', 'pin_none'],
        } as unknown as Sensor['posture'],
      },
    })
    const tag = screen.getByTestId('sensor-posture-tag-button')
    expect(tag).toHaveAccessibleName('Unhardened: 2 gaps. Show how to fix them')
    // The posture section carries the fixes and the hardening guide.
    expect(screen.getByRole('link', { name: 'How to harden a sensor' })).toHaveAttribute(
      'href',
      expect.stringContaining('/sensors/security/')
    )
  })

  it('shows no bare ellipsis for a sensor without a key prefix', () => {
    open({ sensor: { ...sensor, api_key_prefix: '' } })
    const key = screen.getByText('API key').nextElementSibling as HTMLElement
    expect(key.textContent?.startsWith('\u2026')).toBe(false)
  })

  it('there is no Activity tab: the overview summary opens the activity panel', async () => {
    open()
    expect(screen.queryByRole('tab', { name: 'Activity' })).toBeNull()
    expect(screen.getByText('recent activity')).toBeInTheDocument()
  })

  it('Install command opens the Config tab with the snippets', async () => {
    open()
    // The header button (the protocol problem in the callout offers the same fix).
    await userEvent.click(screen.getAllByRole('button', { name: 'Install command' })[0])
    expect(screen.getByText('snippets for s1')).toBeInTheDocument()
  })

  it('a job says how many of its targets are outside the reader’s access', async () => {
    perms.granted.add('sensors:commands:read')
    jobs.list = [
      {
        id: 'c1',
        type: 'scan',
        priority: 'normal',
        status: 'failed',
        payload: { scanner: 'dnsx', targets: ['a.example.com'] },
        names_hidden: 2,
        text_hidden: true,
        created_at: '2026-10-07T10:00:00Z',
      },
    ]
    open()
    await userEvent.setup().click(screen.getByRole('tab', { name: 'Jobs' }))
    expect(screen.getByText('a.example.com')).toBeInTheDocument()
    expect(screen.getByText('2 more targets outside your access')).toBeInTheDocument()
    expect(screen.getByText(/Error texts are left out/)).toBeInTheDocument()
    jobs.list = []
  })

  it('no Setup & health tab on an API without config health', () => {
    open()
    expect(screen.queryByRole('tab', { name: 'Setup & health' })).toBeNull()
  })

  it('Setup & health is the last tab when the setup is fine', () => {
    open({ sensor: { ...sensor, config_health: 'ok' } })
    const tabs = within(screen.getByRole('dialog')).getAllByRole('tab')
    expect(tabs.map((t) => t.textContent)).toEqual([
      'Overview',
      'Jobs',
      'Manifest',
      'Config',
      'Setup & health',
    ])
    expect(screen.getByRole('tab', { name: 'Overview' })).toHaveAttribute('aria-selected', 'true')
    expect(screen.queryByText('Setup OK')).toBeNull()
  })

  it('opens on Setup & health, first, when the setup needs someone', () => {
    open({ sensor: { ...sensor, config_health: 'blocked' } })
    const tabs = within(screen.getByRole('dialog')).getAllByRole('tab')
    expect(tabs[0]).toHaveTextContent('Setup & health')
    expect(tabs[0]).toHaveAttribute('aria-selected', 'true')
    expect(document.querySelector('[data-check="platform.tls"]')).toHaveTextContent(
      'The CA file cannot be read'
    )
    // The header tag says so too.
    expect(screen.getAllByText('Setup blocked').length).toBeGreaterThan(0)
  })
})
