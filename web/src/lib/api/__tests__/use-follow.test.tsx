/**
 * A page opened on running work follows it to its end. SWR asked the page's own
 * interval function before the first answer, got 0 and never read again: the
 * page stood still until somebody loaded it anew.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, renderHook } from '@testing-library/react'
import { SWRConfig } from 'swr'
import type { ReactNode } from 'react'

import { swrDefaultConfig } from '@/lib/swr-config'
import {
  dashboardRefreshInterval,
  MIN_POLL_MS,
  type DashboardData,
} from '@/features/dashboards/api/widget-data'
import { FOLLOW_RETRY_MS, useFollow } from '../use-follow'

type Work = { state: 'none' | 'running' | 'done' }
const every = (w: Work) => ({ none: 60_000, running: 5_000, done: 0 })[w.state]

const wrapper = ({ children }: { children: ReactNode }) => (
  <SWRConfig value={{ ...swrDefaultConfig, provider: () => new Map() }}>{children}</SWRConfig>
)

async function advance(ms: number) {
  for (let t = 0; t < ms; t += 250) {
    await act(async () => {
      await vi.advanceTimersByTimeAsync(250)
    })
  }
}

const read = vi.fn<(url: string) => Promise<Work>>()
const open = (key: string | null = '/work') =>
  renderHook(
    ({ k }: { k: string | null }) => {
      const { data, error } = useFollow<Work>(k, read, every)
      return { data, error }
    },
    { wrapper, initialProps: { k: key } }
  )
const status = (statusCode: number) => Object.assign(new Error('refused'), { statusCode })

function tab(state: 'visible' | 'hidden') {
  vi.spyOn(document, 'visibilityState', 'get').mockReturnValue(state)
  document.dispatchEvent(new Event('visibilitychange'))
}

beforeEach(() => {
  vi.useFakeTimers()
  read.mockReset()
})
afterEach(() => {
  vi.restoreAllMocks()
  vi.useRealTimers()
})

describe('useFollow', () => {
  it('follows work whose first answer takes 3 seconds, to its end and no further', async () => {
    read
      .mockImplementationOnce(
        () => new Promise((resolve) => setTimeout(() => resolve({ state: 'running' }), 3_000))
      )
      .mockResolvedValueOnce({ state: 'running' })
      .mockResolvedValue({ state: 'done' })
    const { result } = open()
    await advance(3_500)
    expect(result.current.data?.state).toBe('running')
    // The tick at 5 s falls into SWR's own 2 s of not asking twice after an answer.
    await advance(12_500)
    expect(result.current.data?.state).toBe('done')
    const reads = read.mock.calls.length
    expect(reads).toBe(3)
    await advance(300_000)
    expect(read).toHaveBeenCalledTimes(reads)
  })

  it('asks again soon when the answer at the due time is still the old one', async () => {
    const due = new Date(Date.now() + 60 * 60_000).toISOString()
    const figures = { facts_built_at: '2026-01-01T00:00:00Z', next_refresh_at: due }
    const get = vi.fn(async () => ({ ...figures }) as DashboardData)
    renderHook(() => useFollow<DashboardData>('/figures', get, dashboardRefreshInterval), {
      wrapper,
    })
    await advance(1_000)
    expect(get).toHaveBeenCalledTimes(1)
    await advance(60 * 60_000 + 6_000)
    expect(get).toHaveBeenCalledTimes(2)
    await advance(MIN_POLL_MS + 1_000)
    expect(get).toHaveBeenCalledTimes(3)
    await advance(MIN_POLL_MS + 1_000)
    expect(get).toHaveBeenCalledTimes(4)
  })

  it('does not ask twice while the first answer is on its way', async () => {
    read.mockImplementation(() => new Promise(() => {}))
    open()
    await advance(30_000)
    expect(read).toHaveBeenCalledTimes(1)
  })

  it('goes on after reads that failed, also when SWR has given up', async () => {
    for (let i = 0; i < 6; i++) read.mockRejectedValueOnce(status(503))
    read.mockResolvedValue({ state: 'running' })
    const { result } = open()
    await advance(180_000)
    expect(result.current.data?.state).toBe('running')
    const reads = read.mock.calls.length
    await advance(6_000)
    expect(read.mock.calls.length).toBeGreaterThan(reads)
  })

  it('sees work that begins later', async () => {
    read.mockResolvedValueOnce({ state: 'none' }).mockResolvedValue({ state: 'running' })
    const { result } = open()
    await advance(1_000)
    expect(result.current.data?.state).toBe('none')
    await advance(61_000)
    expect(result.current.data?.state).toBe('running')
  })

  it.each([403, 404])('takes a %i for an answer', async (code) => {
    read.mockRejectedValue(status(code))
    open()
    await advance(300_000)
    // The timer set before the refusal may still be there; nothing after it.
    expect(read.mock.calls.length).toBeLessThanOrEqual(2)
  })

  it('does not ask from a hidden tab, and goes on when it is shown again', async () => {
    read.mockResolvedValue({ state: 'running' })
    open()
    await advance(1_000)
    tab('hidden')
    const reads = read.mock.calls.length
    await advance(120_000)
    expect(read).toHaveBeenCalledTimes(reads)
    tab('visible')
    await advance(FOLLOW_RETRY_MS + 500)
    expect(read.mock.calls.length).toBeGreaterThan(reads)
  })

  it('does not retry a failed read from a hidden tab', async () => {
    read.mockRejectedValue(status(503))
    open()
    await advance(15_000)
    tab('hidden')
    // SWR planned one more try, after a random wait, while the tab was open.
    await advance(120_000)
    const reads = read.mock.calls.length
    await advance(120_000)
    expect(read).toHaveBeenCalledTimes(reads)
    read.mockResolvedValue({ state: 'done' })
    await act(async () => tab('visible'))
    await advance(61_000)
    expect(read.mock.calls.length).toBeGreaterThan(reads)
  })

  it('asks nothing without a key', async () => {
    open(null)
    await advance(60_000)
    expect(read).not.toHaveBeenCalled()
  })
})
