import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

let show = ''
let total = 3
let extra: Record<string, unknown>[] = []
const setUrl = vi.hoisted(() => vi.fn())
vi.mock('@/hooks/use-url-param', () => ({
  useUrlFilter: (_key: string, fallback: string) => [show || fallback, setUrl],
}))
vi.mock('@/components/layout', () => ({
  Main: ({ children }: { children: React.ReactNode }) => <main>{children}</main>,
}))

const sim = (id: string, over: Record<string, unknown>) => ({
  id,
  name: `Sim ${id}`,
  status: 'active',
  last_result: '',
  detection_rate: 50,
  mitre_technique_id: '',
  mitre_technique_name: '',
  mitre_tactic: '',
  simulation_type: 'atomic',
  last_run_at: '',
  ...over,
})

vi.mock('@/features/simulation/api/use-simulation-api', () => ({
  useSimulation: () => ({ data: undefined, isValidating: false }),
  useSimulationRuns: () => ({
    data: undefined,
    error: undefined,
    isLoading: false,
    mutate: () => {},
  }),
  useSimulations: () => ({
    data: {
      data: [
        sim('a', { last_result: 'bypassed' }),
        sim('b', { last_result: 'detected' }),
        sim('c', { status: 'draft' }),
        ...extra,
      ],
      total,
    },
    isLoading: false,
    mutate: vi.fn(),
  }),
  useRunSimulation: () => ({ trigger: vi.fn() }),
}))

const { default: AttackSimulationPage } = await import('../page')

beforeEach(() => {
  show = ''
  total = 3
  extra = []
  setUrl.mockReset()
})

describe('attack simulation metric strip', () => {
  it('has only filter tiles (no averages) and toggles the bypassed filter', async () => {
    render(<AttackSimulationPage />)
    const tiles = document.querySelectorAll('[data-slot="metric-strip"] button')
    expect(tiles).toHaveLength(4)
    expect(screen.queryByText(/Avg detection rate/)).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: /Bypassed/ }))
    expect(setUrl).toHaveBeenCalledWith('bypassed')
  })

  it('says so when not every simulation could be loaded', () => {
    const { rerender } = render(<AttackSimulationPage />)
    expect(screen.queryByText(/Showing the first/)).toBeNull()
    total = 1200
    rerender(<AttackSimulationPage key="capped" />)
    expect(screen.getByText('Showing the first 3 of 1,200')).toBeInTheDocument()
  })

  it('lists only bypassed simulations when the bypassed filter is on', () => {
    show = 'bypassed'
    render(<AttackSimulationPage />)
    expect(screen.getByText('Sim a')).toBeInTheDocument()
    expect(screen.queryByText('Sim b')).toBeNull()
    expect(screen.queryByText('Sim c')).toBeNull()
  })

  it('gives no detection rate when no run measured one', () => {
    extra = [
      sim('d', { last_result: 'expected', detection_rate: 0 }),
      sim('e', { last_result: 'prevented', detection_rate: 0 }),
    ]
    render(<AttackSimulationPage />)
    expect(screen.getByText('Expected')).toBeInTheDocument()
    expect(screen.getAllByTitle('Not measured').length).toBeGreaterThanOrEqual(2)
    expect(screen.queryByText('0%')).toBeNull()
  })
})
