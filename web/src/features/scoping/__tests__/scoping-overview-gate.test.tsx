import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'

import { ScopingOverview } from '../components/scoping-overview'

let granted = new Set<string>()
let summary: unknown
vi.mock('@/lib/permissions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/permissions')>()),
  useHasPermission: (p: string) => granted.has(p),
  useNavItemAccess: () => () => true,
}))
vi.mock('../api', () => ({
  useScopingSummary: () => ({
    data: summary,
    error: undefined,
    isLoading: false,
    mutate: vi.fn(),
  }),
}))

const base = {
  active_cycle: null,
  crown_jewels: { total: 0, with_owner: 0 },
  business_services: { total: 0, with_assets: 0 },
  business_units: { total: 0 },
  assets: { total: 0, in_business_unit: 0 },
  boundary: { targets: 0, targets_waiting: 0, exclusions: 0 },
  attacker_profiles: { total: 0 },
  threat_models: { total: 0, crown_jewels_covered: 0 },
  cycles: { total: 0 },
}
const cycle = {
  id: 'c1',
  name: 'Q4',
  status: 'active',
  start_date: null,
  end_date: null,
  objectives: 0,
  success_criteria: 0,
  in_scope_services: 0,
  exclusions: 0,
  threat_scenarios: 0,
  scope_assets: 0,
  attacker_profiles: 0,
}

// The next step's "Start a cycle" needs the permission to create one; the
// rest of the setup (scope, crown jewels) comes first.
const ready = {
  ...base,
  crown_jewels: { total: 2, with_owner: 2 },
  boundary: { targets: 3, targets_waiting: 0, exclusions: 0 },
  threat_models: { total: 2, crown_jewels_covered: 2 },
}

describe('scoping overview: Start a cycle', () => {
  beforeEach(() => {
    granted = new Set()
    summary = ready
  })

  it('is not the next step without ctem:cycles:write', () => {
    render(<ScopingOverview />)
    expect(screen.queryByText('Start a cycle')).toBeNull()
    // A step was passed over for this reader, so nothing claims the setup is done.
    expect(screen.queryByText('Scoping is set up')).toBeNull()
    expect(screen.getByText('Nothing needs you')).toBeInTheDocument()
  })

  it('is the next step with ctem:cycles:write', () => {
    granted = new Set(['ctem:cycles:write'])
    render(<ScopingOverview />)
    expect(screen.getByText('Start a cycle')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Start' })).toHaveAttribute('href', '/cycles?new=1')
  })

  it('opens the running cycle for readers once everything is set up', () => {
    summary = { ...ready, active_cycle: cycle }
    render(<ScopingOverview />)
    expect(screen.getByRole('link', { name: 'Open' })).toHaveAttribute('href', '/cycles/c1')
  })

  it('asks for scope first on a new organization', () => {
    summary = base
    granted = new Set(['ctem:cycles:write', 'attack_surface:scope:write'])
    render(<ScopingOverview />)
    expect(screen.getByText('Add what you own')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Add' })).toHaveAttribute('href', '/scope')
  })
})
