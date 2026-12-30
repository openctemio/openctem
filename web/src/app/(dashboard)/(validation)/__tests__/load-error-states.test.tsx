/**
 * Validation hub, ATT&CK coverage and attack simulation (the campaigns list
 * has its own tests in features/campaigns): a
 * failed read says so with Retry. The hub used to show a dash with no
 * explanation, and ATT&CK coverage drew an empty heatmap (0% covered).
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), refresh: vi.fn() }),
  usePathname: () => '/validation',
  useSearchParams: () => new URLSearchParams(),
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1', name: 'Acme', slug: 'acme', role: 'owner' } }),
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  useHasPermission: () => true,
  usePermissions: () => ({ can: () => true, canAny: () => true, canAll: () => true }),
}))
const perm = vi.hoisted(() => ({ admin: true }))
vi.mock('@/context/permission-provider', async (orig) => ({
  ...(await orig<typeof import('@/context/permission-provider')>()),
  usePermissions: () => ({
    hasPermission: (p: string) => perm.admin || p !== 'pentest:campaigns:delete',
    can: () => true,
  }),
  useRolePermissions: () => ({ isAdmin: perm.admin }),
}))
vi.mock('@/context/brand-provider', async (orig) => ({
  ...(await orig<typeof import('@/context/brand-provider')>()),
  useDocsHref: () => (p: string) => p,
}))

const coverage = vi.fn()
vi.mock('@/features/validation/api/use-validation-coverage', () => ({
  useValidationCoverage: () => coverage(),
}))
vi.mock('@/features/findings/api/use-findings-count', () => ({
  useFindingsCount: () => 0,
}))
vi.mock('@/features/closure-review/api', () => ({ useReadyToCloseCount: () => 0 }))
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({
  useModuleEnabled: () => true,
  useTenantModules: () => ({
    moduleIds: ['pentest', 'attack_simulation'],
    notEntitledModuleIds: [],
    isLoading: false,
  }),
}))

const pentestFindings = vi.fn()
const campaigns = vi.fn()
const simulations = vi.fn()
vi.mock('@/features/pentest/api/use-pentest-api', async (orig) => ({
  ...(await orig<typeof import('@/features/pentest/api/use-pentest-api')>()),
  usePentestTechniqueCounts: () => pentestFindings(),
  useAdaptedPentestFindingPage: () => ({ data: undefined }),
  useAdaptedCampaigns: () => campaigns(),
}))
vi.mock('@/features/simulation/api/use-simulation-api', async (orig) => ({
  ...(await orig<typeof import('@/features/simulation/api/use-simulation-api')>()),
  useSimulation: () => ({ data: undefined, isValidating: false }),
  useSimulations: () => simulations(),
  useSimulationTechniqueCounts: () => simulations(),
  useRunSimulation: () => ({ trigger: vi.fn(), isMutating: false }),
}))
vi.mock('@/features/pentest/components/campaign-create-wizard', () => ({
  CampaignCreateWizard: () => null,
}))

import ValidationPage from '../validation/page'
import AttackCoveragePage from '../validation/attack-coverage/page'
import AttackSimulationPage from '../attack-simulation/page'

const apiError = new Error('boom: upstream timeout')
const idle = { data: undefined, error: undefined, isLoading: false, mutate: vi.fn() }

beforeEach(() => {
  coverage.mockReset()
  pentestFindings.mockReset()
  campaigns.mockReset()
  simulations.mockReset()
})

describe('/validation', () => {
  it('names a failed coverage read and offers Retry instead of a bare dash', () => {
    const retry = vi.fn()
    coverage.mockReturnValue({ ...idle, error: apiError, mutate: retry })
    campaigns.mockReturnValue(idle)
    render(<ValidationPage />)
    expect(screen.getByText(/Couldn't load validation coverage/i)).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: /retry/i }))
    expect(retry).toHaveBeenCalledTimes(1)
  })
})

describe('/validation/attack-coverage', () => {
  it('shows a failed read as an error with Retry for both sources, not an empty heatmap', () => {
    const retryFindings = vi.fn()
    const retrySims = vi.fn()
    pentestFindings.mockReturnValue({ ...idle, error: apiError, mutate: retryFindings })
    simulations.mockReturnValue({ ...idle, data: { data: [], total: 0 }, mutate: retrySims })
    render(<AttackCoveragePage />)
    expect(screen.getByText(/Couldn't load ATT&CK coverage/i)).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: /retry/i }))
    expect(retryFindings).toHaveBeenCalledTimes(1)
    expect(retrySims).toHaveBeenCalledTimes(1)
  })

  it('also fails when only the simulations read fails', () => {
    pentestFindings.mockReturnValue({ ...idle, data: { data: [], total: 0 } })
    simulations.mockReturnValue({ ...idle, error: apiError })
    render(<AttackCoveragePage />)
    expect(screen.getByText(/Couldn't load ATT&CK coverage/i)).toBeInTheDocument()
  })
})

describe('/validation/attack-coverage counts', () => {
  it('uses the counts of the server: findings, simulations and techniques', () => {
    pentestFindings.mockReturnValue({
      ...idle,
      data: {
        total: 431,
        data: [
          { technique_id: 'T1190', owasp_category: '', severity: 'critical', count: 421 },
          { technique_id: '', owasp_category: '', severity: 'low', count: 10 },
        ],
      },
    })
    const sim = { tactic: 'Initial Access', technique_id: 'T1190', technique_name: 'x' }
    simulations.mockReturnValue({
      ...idle,
      data: {
        data: [
          { ...sim, last_result: 'bypassed', count: 61 },
          { ...sim, last_result: 'detected', count: 72 },
        ],
      },
    })
    render(<AttackCoveragePage />)
    for (const n of ['431', '61', '72']) expect(screen.getByText(n)).toBeInTheDocument()
    // One cell: every finding and simulation of the technique.
    expect(screen.getAllByText(String(421 + 61 + 72)).length).toBeGreaterThan(0)
    expect(screen.getByText(/^1 of \d+ techniques covered/)).toBeInTheDocument()
  })
})

describe('/attack-simulation', () => {
  it('shows a failed read as an error with Retry, not "No simulations yet"', () => {
    const retry = vi.fn()
    simulations.mockReturnValue({ ...idle, error: apiError, mutate: retry })
    render(<AttackSimulationPage />)
    expect(screen.getByText(/Couldn't load simulations/i)).toBeInTheDocument()
    expect(screen.queryByText(/No simulations/i)).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: /retry/i }))
    expect(retry).toHaveBeenCalledTimes(1)
  })
})
