/** Run sends live safe-check traffic: nothing is dispatched until it is confirmed. */
import { describe, it, expect, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const runSimulation = vi.hoisted(() => vi.fn())
vi.mock('@/features/simulation/api/use-simulation-api', () => ({
  useSimulationRuns: () => ({
    data: undefined,
    error: undefined,
    isLoading: false,
    mutate: () => {},
  }),
  useSimulations: () => ({
    data: {
      data: [
        {
          id: 's-1',
          name: 'Credential dumping',
          status: 'active',
          simulation_type: 'atomic',
          mitre_technique_id: 'T1003',
          mitre_technique_name: 'OS Credential Dumping',
          last_result: '',
          detection_rate: 0,
          last_run_at: null,
        },
        {
          id: 's-2',
          name: 'Lateral movement',
          status: 'draft',
          simulation_type: 'atomic',
          mitre_technique_id: 'T1021',
          mitre_technique_name: 'Remote Services',
          last_result: '',
          detection_rate: 0,
          last_run_at: null,
        },
      ],
    },
    isLoading: false,
    mutate: vi.fn(),
  }),
  useRunSimulation: () => ({ trigger: runSimulation }),
}))
vi.mock('@/components/layout', () => ({
  Main: ({ children }: { children: React.ReactNode }) => <main>{children}</main>,
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

import AttackSimulationPage from '../page'

/** Run of the active simulation (the draft one's Run is disabled). */
async function activeRun() {
  const runs = await screen.findAllByRole('button', { name: 'Run' })
  const enabled = runs.filter((b) => !(b as HTMLButtonElement).disabled)
  expect(enabled).toHaveLength(1)
  return enabled[0]
}

describe('Attack simulation Run', () => {
  it('dispatches only after the confirmation', async () => {
    runSimulation.mockResolvedValue({ result: 'detected' })
    render(<AttackSimulationPage />)
    await userEvent.click(await activeRun())
    expect(runSimulation).not.toHaveBeenCalled()
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent('Run the simulation "Credential dumping" now?')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Run simulation' }))
    await waitFor(() => expect(runSimulation).toHaveBeenCalledWith('s-1'))
  })

  it('Cancel dispatches nothing', async () => {
    runSimulation.mockReset()
    render(<AttackSimulationPage />)
    await userEvent.click(await activeRun())
    await userEvent.click(
      within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Cancel' })
    )
    expect(runSimulation).not.toHaveBeenCalled()
  })

  it('a simulation that is not active says why Run is disabled', async () => {
    runSimulation.mockReset()
    render(<AttackSimulationPage />)
    const runs = await screen.findAllByRole('button', { name: 'Run' })
    const disabled = runs.filter((b) => (b as HTMLButtonElement).disabled)
    expect(disabled).toHaveLength(1)
    // The reason is on a focusable wrapper: a disabled button gets no focus.
    const wrapper = disabled[0].parentElement as HTMLElement
    expect(wrapper).toHaveAttribute('tabindex', '0')
    expect(wrapper).toHaveAttribute(
      'aria-label',
      'Run: Only an active simulation can be run. This one is: Draft.'
    )
    await userEvent.click(disabled[0])
    expect(screen.queryByRole('alertdialog')).toBeNull()
  })
})
