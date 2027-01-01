/**
 * Scoping overview: readiness rules (pure), the page (one summary call, module
 * rows hidden, each row links to the page that fixes it), and the dashboard
 * loop tile that used to say "designate" with nine crown jewels designated.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'
import type { ReactNode } from 'react'
import { nextStep, readinessRows, readinessScore, visibleReadiness } from '../readiness'
import type { ScopingSummary } from '../api'
import { ScopingOverview } from '../components/scoping-overview'
import { I18nProvider } from '@/context/i18n-provider'
import { getDictionary, translate } from '@/lib/i18n'

const tEn = (key: string, fallback?: string, vars?: Record<string, string | number>) =>
  translate(getDictionary('en'), key, fallback, vars)

const api = vi.hoisted(() => ({ get: vi.fn() }))
vi.mock('@/lib/api/client', () => api)
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => ({ currentTenant: { id: 't1' } }) }))

let modules: string[] = []
vi.mock('@/lib/permissions', async (orig) => {
  const actual = await orig<typeof import('@/lib/permissions')>()
  return {
    ...actual,
    usePermissions: () => ({ can: () => true }),
    useHasPermission: () => true,
    useNavItemAccess:
      () =>
      ({ module }: { module?: string }) =>
        !module || modules.includes(module),
  }
})

/** Live org-tenant on 2026-10-02 (doc §5.2), plus a cycle in planning. */
const LIVE: ScopingSummary = {
  active_cycle: {
    id: 'c1',
    name: 'test',
    status: 'planning',
    start_date: null,
    end_date: null,
    objectives: 0,
    success_criteria: 0,
    in_scope_services: 0,
    exclusions: 0,
    threat_scenarios: 0,
    scope_assets: 0,
    attacker_profiles: 0,
  },
  crown_jewels: { total: 9, with_owner: 3 },
  business_services: { total: 3, with_assets: 2 },
  business_units: { total: 4 },
  assets: { total: 69, in_business_unit: 0 },
  boundary: { targets: 5, targets_waiting: 2, exclusions: 3 },
  attacker_profiles: { total: 8 },
  threat_models: { total: 3, crown_jewels_covered: 3 },
  cycles: { total: 1 },
}

const ALL = ['ctem_cycles', 'business_services', 'business_units', 'scope_config', 'threat_model']

const wrap = (ui: ReactNode) =>
  render(<SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{ui}</SWRConfig>)

beforeEach(() => {
  vi.clearAllMocks()
  modules = ALL
  api.get.mockResolvedValue(LIVE)
})

describe('readinessRows', () => {
  const rows = readinessRows(LIVE, tEn)
  const row = (key: string) => rows.find((r) => r.key === key)!

  it('measures each artifact against the summary', () => {
    expect(row('cycle')).toMatchObject({ ready: false, href: '/cycles/c1' })
    expect(row('crown_jewels')).toMatchObject({ ready: true, value: '9 assets' })
    expect(row('crown_jewel_owners')).toMatchObject({ ready: false, value: '3 of 9' })
    expect(row('service_assets')).toMatchObject({ ready: false, value: '2 of 3' })
    expect(row('business_units')).toMatchObject({ ready: false, value: '0 of 69', href: '/assets' })
    expect(row('boundary')).toMatchObject({
      ready: true,
      value: '5 entries in effect, 3 exclusions, 2 waiting for approval',
    })
    expect(row('attacker_profiles')).toMatchObject({
      ready: false,
      href: '/cycles/c1?tab=profiles',
    })
    expect(row('threat_models')).toMatchObject({ ready: false, value: '3 of 9' })
    expect(readinessScore(rows)).toEqual({ ready: 3, total: 9 })
  })

  it('an active cycle with a charter is ready', () => {
    const r = readinessRows(
      { ...LIVE, active_cycle: { ...LIVE.active_cycle!, status: 'active', objectives: 2 } },
      tEn
    )
    expect(r.find((x) => x.key === 'cycle')!.ready).toBe(true)
  })

  it('no cycle points at the cycle list', () => {
    const r = readinessRows({ ...LIVE, active_cycle: null }, tEn)
    expect(r.find((x) => x.key === 'cycle')).toMatchObject({ href: '/cycles', action: 'Start' })
  })

  it('rows about a module that is off are left out', () => {
    const v = visibleReadiness(rows, (m) => m !== 'business_units' && m !== 'threat_model')
    expect(v.map((r) => r.key)).not.toContain('business_units')
    expect(v.map((r) => r.key)).not.toContain('threat_models')
    expect(v).toHaveLength(7)
  })
})

describe('nextStep', () => {
  const on = () => true
  const step = (sum: ScopingSummary, can = true, moduleOn: (m: string) => boolean = on) =>
    nextStep(sum, tEn, moduleOn, can)

  it('ranks scope, crown jewels, cycle, services, threats, owners', () => {
    expect(step({ ...LIVE, boundary: { ...LIVE.boundary, targets: 0 } }).key).toBe('scope')
    expect(step({ ...LIVE, crown_jewels: { total: 0, with_owner: 0 } }).key).toBe('crown_jewels')
    expect(step(LIVE)).toMatchObject({ key: 'cycle', title: 'Start test' })
    const active = { ...LIVE, active_cycle: { ...LIVE.active_cycle!, status: 'active' as const } }
    expect(step(active)).toMatchObject({ key: 'service_assets', title: 'Link assets to 1 service' })
    const linked = { ...active, business_services: { total: 3, with_assets: 3 } }
    expect(step(linked)).toMatchObject({
      key: 'threats',
      title: 'Check threats for 6 crown jewels',
    })
    const covered = { ...linked, threat_models: { total: 9, crown_jewels_covered: 9 } }
    expect(step(covered)).toMatchObject({ key: 'owners', title: 'Give 6 crown jewels an owner' })
    const done = { ...covered, crown_jewels: { total: 9, with_owner: 9 } }
    expect(step(done)).toMatchObject({ key: 'done', action: { href: '/cycles/c1' } })
  })

  it('does not claim that scans run only on what is in scope', () => {
    const why = step({ ...LIVE, boundary: { ...LIVE.boundary, targets: 0 } }).why
    expect(why).toBe('Add the domains and addresses you own, so scans test them fully.')
  })

  it('skips a rule whose module is off', () => {
    const off = (m: string) => m !== 'scope_config' && m !== 'ctem_cycles'
    const sum = { ...LIVE, boundary: { ...LIVE.boundary, targets: 0 } }
    expect(step(sum, true, off).key).toBe('service_assets')
  })

  it('does not offer to start a cycle without the permission', () => {
    expect(step({ ...LIVE, active_cycle: null }, false).key).toBe('service_assets')
    expect(step({ ...LIVE, active_cycle: null }, true).action?.href).toBe('/cycles?new=1')
  })
})

describe('a reader limited to part of the organization', () => {
  // 14 crown jewels exist, none of them in this reader's assets.
  const PART: ScopingSummary = {
    ...LIVE,
    scoped: true,
    crown_jewels: { total: 0, with_owner: 0 },
    business_services: { total: 0, with_assets: 0 },
    business_units: { total: 0 },
    assets: { total: 1, in_business_unit: 0 },
    threat_models: { total: 3, crown_jewels_covered: 0 },
  }

  it('reads "in your part", never a bare zero', () => {
    const rows = readinessRows(PART, tEn)
    const value = (key: string) => rows.find((r) => r.key === key)!.value
    for (const key of [
      'crown_jewels',
      'crown_jewel_owners',
      'service_assets',
      'business_units',
      'threat_models',
    ]) {
      expect(value(key)).toMatch(/in your part$/)
    }
    expect(rows.find((r) => r.key === 'crown_jewels')!.action).not.toBe('Designate')
  })

  it('is not told to mark a crown jewel', () => {
    const step = nextStep(PART, tEn, () => true, true)
    expect(step.key).not.toBe('crown_jewels')
    expect(step.title).not.toMatch(/crown jewel/i)
  })

  it('labels the page figures and offers no "Mark" step', async () => {
    api.get.mockResolvedValue(PART)
    wrap(<ScopingOverview />)
    expect((await screen.findAllByText(/in your part/)).length).toBeGreaterThan(0)
    expect(screen.queryByText('Choose your crown jewels')).toBeNull()
    expect(screen.queryByRole('link', { name: /Mark/ })).toBeNull()
  })
})

describe('ScopingOverview', () => {
  it('shows one next step, the page figures and the folded checklist from one call', async () => {
    wrap(<ScopingOverview />)
    expect(await screen.findByText('Start test')).toBeInTheDocument()
    expect(api.get).toHaveBeenCalledTimes(1)
    expect(api.get).toHaveBeenCalledWith('/api/v1/scoping/summary')
    expect(screen.getByRole('link', { name: 'Open' })).toHaveAttribute('href', '/cycles/c1')
    expect(screen.getByText('Crown jewels')).toBeInTheDocument()
    expect(screen.queryByText('Readiness')).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'Checklist (3 of 9 ready)' }))
    const map = screen.getByRole('link', { name: 'Map: Assets mapped to a business unit' })
    expect(map).toHaveAttribute('href', '/assets')
  })

  it('leaves out what belongs to modules that are off', async () => {
    modules = ['scope_config']
    wrap(<ScopingOverview />)
    expect(await screen.findByText('Give 6 crown jewels an owner')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Checklist (2 of 3 ready)' })).toBeInTheDocument()
    expect(screen.queryByText('Crown jewels with a threat model')).toBeNull()
  })

  it('shows an error with retry when the summary fails', async () => {
    api.get.mockRejectedValue(new Error('boom'))
    wrap(<ScopingOverview />)
    expect(await screen.findByText(/Couldn't load the scoping summary/)).toBeInTheDocument()
  })
})

describe('ScopingOverview in Vietnamese', () => {
  it('shows the next step, the checklist and the status in Vietnamese', async () => {
    api.get.mockResolvedValue({
      ...LIVE,
      active_cycle: {
        ...LIVE.active_cycle!,
        status: 'closed',
        start_date: '2026-10-01',
        end_date: '2026-12-31',
      },
    })
    wrap(
      <I18nProvider locale="vi">
        <ScopingOverview />
      </I18nProvider>
    )
    expect(await screen.findByText('Bước tiếp theo')).toBeInTheDocument()
    expect(screen.getByText('Bắt đầu test')).toBeInTheDocument()
    await userEvent.click(
      screen.getByRole('button', { name: 'Danh sách kiểm tra (3 trên 9 đã sẵn sàng)' })
    )
    expect(screen.getByText('Đã xác định tài sản trọng yếu')).toBeInTheDocument()
    expect(screen.getByText('Tài sản trọng yếu đều có chủ sở hữu')).toBeInTheDocument()
    // The range has no en-dash.
    expect(screen.getAllByText(/ đến /).length).toBeGreaterThan(0)
    expect(screen.queryByText('Readiness')).toBeNull()
    expect(screen.queryByText(/closed/)).toBeNull()
  })
})
