/**
 * ATT&CK coverage counts every simulation that ran: the API names the tactic by
 * its slug, and a technique without a column in the matrix still ran.
 */
import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

const sims = vi.hoisted(() => ({ data: [] as unknown[] }))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => '/validation/attack-coverage',
  useSearchParams: () => new URLSearchParams(),
}))
vi.mock('@/features/pentest/api/use-pentest-api', () => ({
  usePentestTechniqueCounts: () => ({ data: { data: [] }, isLoading: false, mutate: vi.fn() }),
}))
vi.mock('@/features/simulation/api/use-simulation-api', () => ({
  useSimulationTechniqueCounts: () => ({ data: sims, isLoading: false, mutate: vi.fn() }),
}))
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({
  useTenantModules: () => ({ moduleIds: ['pentest', 'attack_simulation'], isLoading: false }),
}))

import MitreCoveragePage from '../page'

const sim = (over: object) => ({
  tactic: 'initial-access',
  technique_id: 'T1190',
  technique_name: 'Exploit Public-Facing Application',
  last_result: 'detected',
  count: 1,
  ...over,
})
const metric = (label: RegExp) => {
  const strip = document.querySelector('[data-slot=metric-strip]') as HTMLElement
  return Array.from(strip.children).find((c) => label.test(c.textContent ?? ''))?.textContent
}

describe('ATT&CK coverage', () => {
  it('counts a detected simulation whose tactic is the slug the API sends', () => {
    sims.data = [sim({})]
    render(<MitreCoveragePage />)
    expect(metric(/detected/i)).toContain('1')
  })

  it('counts one whose technique has no column, and none that never ran', () => {
    sims.data = [
      sim({ tactic: '', technique_id: 'T9999', count: 2 }),
      sim({ technique_id: 'T1566', last_result: '', count: 5 }),
    ]
    render(<MitreCoveragePage />)
    expect(metric(/detected/i)).toContain('2')
    expect(screen.queryByText('5')).toBeNull()
  })

  it('counts nothing for a run that sent nothing', () => {
    sims.data = [sim({ last_result: 'expected', count: 7 })]
    render(<MitreCoveragePage />)
    expect(metric(/simulations detected/i)).toContain('0')
    expect(screen.queryByText('7')).toBeNull()
  })
})
