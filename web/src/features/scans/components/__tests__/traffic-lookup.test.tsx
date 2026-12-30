import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'

import { ApiClientError } from '@/lib/api/error-handler'
import { SWRProvider } from '@/lib/swr-config'
import { TrafficLookup } from '../traffic-lookup'
import { RunLogTab } from '../run-log-tab'

const getMock = vi.fn()
vi.mock('@/lib/api/client', () => ({ get: (url: string) => getMock(url) }))
vi.mock('next/navigation', async (orig) => ({
  ...(await orig<typeof import('next/navigation')>()),
  useRouter: () => ({ push: vi.fn() }),
}))

const wrap = (ui: React.ReactNode) =>
  render(<SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{ui}</SWRConfig>)

const task = {
  task_id: 't1',
  run_id: 'r1',
  tool: 'nuclei',
  tool_version: '3.4.2',
  via: 'direct',
  sensor_name: 'edge',
  seen_address: '198.51.100.7',
  exit_addresses: [],
  checks: ['cve-2024-0001'],
  checks_total: 1,
  hosts_total: 1,
  started_at: '2026-12-20T08:00:00Z',
  completed_at: '2026-12-20T09:00:00Z',
}
const answer = (over: object) => ({
  answer: 'no',
  matches: [],
  from: '2026-12-13T00:00:00Z',
  to: '2026-12-20T00:00:00Z',
  tasks: 0,
  unrecorded_tasks: 0,
  unknown_source_tasks: 0,
  limited: false,
  ...over,
})
const openAt = (search: string) => window.history.replaceState(null, '', `/scans/lookup${search}`)

describe('Was this us?', () => {
  beforeEach(() => {
    getMock.mockReset()
    openAt('')
  })

  it('asks nothing until a host is entered, then asks for the host only', async () => {
    getMock.mockResolvedValue(answer({}))
    wrap(<TrafficLookup />)
    expect(getMock).not.toHaveBeenCalled()
    await userEvent.type(
      screen.getByLabelText('Host or IP address'),
      'https://app.example.com/x?token=secret'
    )
    await userEvent.click(screen.getByRole('button', { name: 'Look up' }))
    expect(await screen.findByText('No, none of our scans match')).toBeInTheDocument()
    const url = new URL(getMock.mock.calls[0][0], 'http://x')
    expect(url.pathname).toBe('/api/v1/scan-runs/lookup')
    expect(url.searchParams.get('q')).toBe('app.example.com')
    expect(new URLSearchParams(window.location.search).get('q')).toBeNull()
    expect(url.search + window.location.search).not.toContain('secret')
  })

  it('says what is wrong with the input and sends nothing', async () => {
    wrap(<TrafficLookup />)
    await userEvent.type(screen.getByLabelText('Host or IP address'), '198.51.100.0/24')
    await userEvent.click(screen.getByRole('button', { name: 'Look up' }))
    const field = screen.getByLabelText('Host or IP address')
    expect(field).toHaveAccessibleDescription('Enter one host name or one IP address.')
    await waitFor(() => expect(field).toHaveFocus())
    expect(getMock).not.toHaveBeenCalled()
  })

  it('never says no when a task is not recorded or the reader cannot see all', async () => {
    openAt('?host=app.example.com')
    getMock.mockResolvedValue(
      answer({ answer: 'not_recorded', tasks: 5, unrecorded_tasks: 2, limited: true })
    )
    wrap(<TrafficLookup />)
    expect(await screen.findByText('Not recorded, so we cannot say no')).toBeInTheDocument()
    expect(screen.getByText('2 tasks have no full run log.')).toBeInTheDocument()
    expect(screen.getByText(/tasks about findings, may be outside your access/)).toBeInTheDocument()
    expect(screen.queryByText('No, none of our scans match')).not.toBeInTheDocument()
  })

  it('says probably us, with the job, for a host that did not respond', async () => {
    openAt('?host=192.0.2.2')
    getMock.mockResolvedValue(
      answer({
        answer: 'likely',
        tasks: 1,
        matches: [
          { task, match: 'job', host: '192.0.2.2', requests: 0, hosts: 1, job_status: 'completed' },
        ],
      })
    )
    wrap(<TrafficLookup />)
    expect(await screen.findByText('Probably us')).toBeInTheDocument()
    expect(
      screen.getByText('A scan job for this host ran at that time. No connection was recorded.')
    ).toBeInTheDocument()
    expect(screen.getAllByText('In the job').length).toBeGreaterThan(0)
    expect(screen.getAllByText('198.51.100.7').length).toBeGreaterThan(0)
  })

  it('shows the matching tasks and names the time zone', async () => {
    openAt('?host=198.51.100.7')
    const m = {
      task,
      requests: 512,
      hosts: 1,
      first_at: task.started_at,
      last_at: task.completed_at,
    }
    getMock.mockResolvedValue(
      answer({
        answer: 'yes',
        tasks: 1,
        matches: [{ ...m, match: 'source' }],
      })
    )
    wrap(<TrafficLookup />)
    expect(await screen.findByText('Yes, our scans match')).toBeInTheDocument()
    expect(screen.getByText(/1 task matches 198\.51\.100\.7/)).toBeInTheDocument()
    expect(screen.getAllByText('Left from it').length).toBeGreaterThan(0)
    expect(screen.getByTestId('run-log-time-zone')).toHaveTextContent(/Times are in .*(UTC|GMT)/)
  })

  // The server runs only a few lookups at one time and says when to ask again.
  describe('while other lookups run', () => {
    const running = new ApiClientError('Too many', 'RATE_LIMIT_EXCEEDED', 429, {
      reason: 'lookups_running',
      retry_after_seconds: 5,
    })
    // The settings of the app: SWR's own would ask again by themselves for ever.
    const inApp = (ui: React.ReactNode) =>
      render(<SWRProvider config={{ provider: () => new Map() }}>{ui}</SWRProvider>)
    const pass = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms))
    beforeEach(() => vi.useFakeTimers())
    afterEach(() => vi.useRealTimers())

    it('keeps loading and asks again by itself when the server said to', async () => {
      openAt('?host=app.example.com')
      getMock.mockRejectedValueOnce(running).mockResolvedValue(answer({}))
      const { container } = inApp(<TrafficLookup />)
      await pass(4900)
      expect(getMock).toHaveBeenCalledTimes(1)
      expect(container.querySelector('[data-slot="skeleton"]')).toBeInTheDocument()
      expect(screen.queryByRole('alert')).not.toBeInTheDocument()
      await pass(200)
      expect(getMock).toHaveBeenCalledTimes(2)
      expect(screen.getByText('No, none of our scans match')).toBeInTheDocument()
    })

    it('says so after three more tries, and asks again only on Retry', async () => {
      openAt('?host=app.example.com')
      getMock.mockRejectedValue(running)
      const { container } = inApp(<TrafficLookup />)
      await pass(14_900)
      expect(getMock).toHaveBeenCalledTimes(3)
      expect(screen.queryByText('Many lookups are running')).not.toBeInTheDocument()
      await pass(200)
      expect(getMock).toHaveBeenCalledTimes(4)
      expect(screen.getByText('Many lookups are running')).toBeInTheDocument()
      expect(screen.queryByRole('alert')).not.toBeInTheDocument()
      await pass(30 * 60_000)
      expect(getMock).toHaveBeenCalledTimes(4)

      getMock.mockRejectedValueOnce(running).mockResolvedValue(answer({}))
      fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
      await pass(100)
      expect(container.querySelector('[data-slot="skeleton"]')).toBeInTheDocument()
      await pass(5000)
      expect(screen.getByText('No, none of our scans match')).toBeInTheDocument()
    })

    it('stops asking for a host that is no longer looked up', async () => {
      openAt('?host=app.example.com')
      getMock.mockRejectedValue(running)
      const { unmount } = inApp(<TrafficLookup />)
      await pass(100)
      unmount()
      await pass(60_000)
      expect(getMock).toHaveBeenCalledTimes(1)
    })

    it('shows any other refusal at once', async () => {
      openAt('?host=app.example.com')
      getMock.mockRejectedValue(new ApiClientError('Slow down', 'RATE_LIMIT_EXCEEDED', 429))
      inApp(<TrafficLookup />)
      await pass(100)
      expect(screen.getByRole('alert')).toBeInTheDocument()
    })
  })
})

describe('Run log tab', () => {
  beforeEach(() => getMock.mockReset())
  const log = (over: object) => ({
    tasks: [],
    hosts: [],
    hosts_total: 0,
    unrecorded_tasks: 0,
    ...over,
  })

  it('tells a run that was not recorded from one that sent nothing', async () => {
    getMock.mockResolvedValue(log({ unrecorded_tasks: 3 }))
    const { unmount } = wrap(<RunLogTab runId="r1" />)
    expect(await screen.findByText('Not recorded')).toBeInTheDocument()
    unmount()
    getMock.mockResolvedValue(log({}))
    wrap(<RunLogTab runId="r1" />)
    expect(await screen.findByText('Nothing was sent to targets')).toBeInTheDocument()
  })

  it('lists hosts, the address traffic left from and the checks', async () => {
    getMock.mockResolvedValue(
      log({
        tasks: [task],
        unrecorded_tasks: 1,
        hosts_total: 1,
        hosts: [
          {
            task_id: 't1',
            host: 'app.example.com',
            addresses: ['203.0.113.5'],
            requests: 512,
            connections: 40,
            first_at: task.started_at,
            last_at: task.completed_at,
            status: { '2xx': 300, '3xx': 0, '4xx': 212, '5xx': 0, error: 0 },
            checks_total: 1,
            outside_targets: false,
          },
        ],
      })
    )
    wrap(<RunLogTab runId="r1" />)
    expect((await screen.findAllByText('app.example.com')).length).toBeGreaterThan(0)
    expect(screen.getByText('1 task has no full run log')).toBeInTheDocument()
    expect(screen.getAllByText('198.51.100.7').length).toBeGreaterThan(0)
    expect(screen.getByText('1 check')).toBeInTheDocument()
    expect(getMock).toHaveBeenCalledWith('/api/v1/scan-runs/r1/log?limit=25&offset=0')
  })
})

describe('checks that could not be sent', () => {
  const show = (over: object) => {
    getMock.mockReset()
    getMock.mockResolvedValue({
      tasks: [{ ...task, ...over }],
      hosts: [],
      hosts_total: 0,
      unrecorded_tasks: 0,
      names_hidden: 0,
    })
    wrap(<RunLogTab runId="r1" />)
  }

  it('says how many and why', async () => {
    show({ checks_not_sent: 106 })
    expect(
      await screen.findByText(
        '106 checks could not be sent from this sensor: its network protection lets only web checks out.'
      )
    ).toBeInTheDocument()
  })

  it('says nothing when there are none or the sensor does not tell', async () => {
    show({ checks_not_sent: 0 })
    expect(await screen.findByText('1 check')).toBeInTheDocument()
    expect(screen.queryByText(/could not be sent/)).toBeNull()
  })
})
