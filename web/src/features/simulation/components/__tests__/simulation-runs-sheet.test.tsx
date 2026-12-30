import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

import type { Simulation, SimulationRun } from '../../api/use-simulation-api'

const api = vi.hoisted(() => ({
  ids: [] as (string | null)[],
  runs: [] as SimulationRun[],
  error: undefined as unknown,
}))
vi.mock('../../api/use-simulation-api', () => ({
  useSimulationRuns: (id: string | null) => {
    api.ids.push(id)
    return {
      data: id
        ? { data: api.runs, total: api.runs.length, page: 1, per_page: 20, total_pages: 1 }
        : undefined,
      error: api.error,
      isLoading: false,
      mutate: vi.fn(),
    }
  },
}))

import { SimulationRunsSheet } from '../simulation-runs-sheet'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

const sim = {
  id: 's1',
  name: 'Credential dumping',
  mitre_technique_id: 'T1003',
  simulation_type: 'atomic',
  total_runs: 2,
} as Simulation

beforeEach(() => {
  api.ids = []
  api.error = undefined
  api.runs = [
    {
      id: 'r1',
      status: 'completed',
      result: 'bypassed',
      detection: 'not_assessed',
      prevention: 'reachable',
      duration_ms: 1500,
      started_at: new Date().toISOString(),
      completed_at: new Date().toISOString(),
    },
  ]
})

describe('SimulationRunsSheet', () => {
  it('requests nothing while closed', () => {
    render(<SimulationRunsSheet simulation={null} onClose={vi.fn()} />)
    expect(api.ids.every((id) => id === null)).toBe(true)
  })

  it('lists the runs of the open simulation', () => {
    render(<SimulationRunsSheet simulation={sim} onClose={vi.fn()} />)
    expect(api.ids).toContain('s1')
    expect(screen.getByText('Run history')).toBeInTheDocument()
    expect(screen.getByTestId('simulation-runs')).toHaveTextContent(
      'Detection: Not assessed. Prevention: Target reachable'
    )
    expect(screen.getByText('1 run')).toBeInTheDocument()
  })

  it('says "Expected" of a run that sent nothing', () => {
    api.runs = [
      { ...api.runs[0], result: 'expected', detection: 'not_expected', prevention: 'not_assessed' },
    ]
    render(<SimulationRunsSheet simulation={sim} onClose={vi.fn()} />)
    const list = screen.getByTestId('simulation-runs')
    expect(list).toHaveTextContent('Expected')
    expect(list).toHaveTextContent('Detection: Not expected. Prevention: Not assessed')
  })

  it('shows the empty state', () => {
    api.runs = []
    render(<SimulationRunsSheet simulation={sim} onClose={vi.fn()} />)
    expect(screen.getByText('Not run yet')).toBeInTheDocument()
  })
})
