/** Run sends live safe-check traffic: nothing is dispatched until it is confirmed. */
import { beforeEach, describe, it, expect, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const runSimulation = vi.hoisted(() => vi.fn())
const detail = vi.hoisted(() => ({ sends: undefined as boolean | undefined, checking: false }))
vi.mock('@/features/simulation/api/use-simulation-api', () => ({
  useSimulation: (id: string) => ({
    data: id && detail.sends !== undefined ? { id, sends_traffic: detail.sends } : undefined,
    isValidating: detail.checking,
  }),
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

import { toast } from 'sonner'
import AttackSimulationPage from '../page'

/** Run of the active simulation (the draft one's Run is disabled). */
async function activeRun() {
  const runs = await screen.findAllByRole('button', { name: 'Run' })
  const enabled = runs.filter((b) => !(b as HTMLButtonElement).disabled)
  expect(enabled).toHaveLength(1)
  return enabled[0]
}

beforeEach(() => {
  detail.sends = true
  detail.checking = false
  runSimulation.mockReset()
  vi.mocked(toast.success).mockClear()
})

describe('Attack simulation Run', () => {
  it('says that nothing is sent when nothing is, and names the result "Expected"', async () => {
    detail.sends = false
    runSimulation.mockResolvedValue({ status: 'completed', result: 'expected' })
    render(<AttackSimulationPage />)
    await userEvent.click(await activeRun())
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent(
      'This works out what your controls should do. Nothing is sent.'
    )
    expect(dialog).not.toHaveTextContent('live safe-check traffic')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Run simulation' }))
    await waitFor(() =>
      expect(toast.success).toHaveBeenCalledWith('Simulation completed: Expected')
    )
  })

  it('warns of traffic when a check is sent, and does not call it completed', async () => {
    runSimulation.mockResolvedValue({ status: 'running', result: '' })
    render(<AttackSimulationPage />)
    await userEvent.click(await activeRun())
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent('This sends live safe-check traffic')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Run simulation' }))
    await waitFor(() =>
      expect(toast.success).toHaveBeenCalledWith(
        'Check sent. Its result appears in the run history.'
      )
    )
  })

  it('waits until it is known whether something is sent', async () => {
    detail.sends = undefined
    detail.checking = true
    render(<AttackSimulationPage />)
    await userEvent.click(await activeRun())
    const dialog = await screen.findByRole('alertdialog')
    expect(within(dialog).getByRole('button', { name: 'Run simulation' })).toBeDisabled()
  })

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
