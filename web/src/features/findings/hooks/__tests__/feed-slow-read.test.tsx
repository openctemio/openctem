/** The once-a-minute read of an open Activity panel, and what ends or delays it. */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, renderHook } from '@testing-library/react'
import { SWRConfig } from 'swr'
import type { ReactNode } from 'react'
import { ApiClientError } from '@/lib/api/error-handler'

const get = vi.hoisted(() => vi.fn())
vi.mock('@/lib/api/client', () => ({ get, post: vi.fn(), put: vi.fn(), del: vi.fn() }))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1' } }),
}))
const channel = vi.hoisted(() => ({ send: (_: unknown) => {} }))
vi.mock('@/hooks/use-websocket', () => ({
  useFindingChannel: (_id: string, o: { onData: (e: unknown) => void }) => {
    channel.send = o.onData
    return { isSubscribed: true, isRefused: false }
  },
}))
import { useFindingActivityFeed } from '../use-finding-activity-feed'

const MINUTE = 60_000
const entry = (n: number) => ({
  id: `a${n}`,
  finding_id: 'f1',
  activity_type: 'severity_changed',
  actor_type: 'system',
  changes: {},
  created_at: new Date(Date.UTC(2026, 0, 1, 0, n)).toISOString(),
})
/** Entries on the server, newest first. */
let stored: ReturnType<typeof entry>[]
let refuse: number | null
/** The activity pages asked for. */
let calls: number[]

function setHidden(hidden: boolean) {
  Object.defineProperty(document, 'hidden', { configurable: true, value: hidden })
  document.dispatchEvent(new Event('visibilitychange'))
}
const pass = (ms: number) => act(async () => void (await vi.advanceTimersByTimeAsync(ms)))

async function openPanel() {
  const cache = new Map()
  const wrapper = ({ children }: { children: ReactNode }) => (
    <SWRConfig value={{ provider: () => cache, dedupingInterval: 0, shouldRetryOnError: false }}>
      {children}
    </SWRConfig>
  )
  const hook = renderHook(() => useFindingActivityFeed('f1'), { wrapper })
  await pass(10)
  act(() => hook.result.current.onPanelOpen(true))
  await pass(10)
  return hook
}
const ids = (h: Awaited<ReturnType<typeof openPanel>>) =>
  h.result.current.activities.map((a) => a.id)

beforeEach(() => {
  vi.useFakeTimers()
  stored = Array.from({ length: 30 }, (_, i) => entry(30 - i))
  refuse = null
  calls = []
  get.mockReset().mockImplementation(async (url: string) => {
    const page = /activities\?page=(\d+)/.exec(url)?.[1]
    if (!page) return { data: [] }
    calls.push(Number(page))
    if (refuse) throw new ApiClientError('no', 'NO', refuse)
    const from = (Number(page) - 1) * 20
    return {
      data: stored.slice(from, from + 20),
      total: stored.length,
      page: Number(page),
      page_size: 20,
      total_pages: Math.ceil(stored.length / 20),
    }
  })
})
afterEach(() => {
  setHidden(false)
  vi.useRealTimers()
})

describe('the slow read of an open Activity panel', () => {
  it('brings an entry that no event announced, once a minute', async () => {
    const h = await openPanel()
    stored = [entry(31), ...stored]
    calls = []
    await pass(MINUTE)
    expect(calls).toEqual([1])
    expect(ids(h)[0]).toBe('a31')
    expect(h.result.current.total).toBe(31)
    await pass(MINUTE)
    expect(calls).toEqual([1, 1])
  })

  it('brings the label of what an AI did for a person, which the live event lacks', async () => {
    const h = await openPanel()
    const byPerson = { ...entry(31), actor_type: 'user', actor_id: 'u1', actor_name: 'Le Ha' }
    // The read the event starts fails: the entry waits, it is not shown without its label.
    refuse = 500
    act(() => channel.send({ type: 'activity_created', activity: byPerson }))
    await pass(10)
    expect(ids(h)).not.toContain('a31')
    refuse = null
    stored = [{ ...byPerson, via: { kind: 'connected', name: 'Claude' } } as never, ...stored]
    await pass(MINUTE)
    const item = h.result.current.items.find((i) => i.id === 'a31')
    expect(item?.actor).toMatchObject({ name: 'Le Ha', via: { name: 'Claude' } })
  })

  it('reads nothing while the panel is closed', async () => {
    const h = await openPanel()
    act(() => h.result.current.onPanelOpen(false))
    calls = []
    await pass(5 * MINUTE)
    expect(calls).toEqual([])
  })

  it('reads nothing in a hidden tab, and once when it is shown again', async () => {
    await openPanel()
    calls = []
    setHidden(true)
    await pass(5 * MINUTE)
    expect(calls).toEqual([])
    setHidden(false)
    await pass(10)
    expect(calls).toEqual([1])
  })

  it('reads the first page only, and loses no entry of the older ones', async () => {
    const h = await openPanel()
    act(() => h.result.current.loadOlder())
    await pass(10)
    expect(ids(h)).toHaveLength(30)
    stored = [entry(31), ...stored]
    calls = []
    await pass(MINUTE)
    expect(calls).toEqual([1])
    expect(new Set(ids(h)).size).toBe(31)
    expect(ids(h)).toHaveLength(31)
  })

  it('waits a full minute again after a live event made it read', async () => {
    await openPanel()
    await pass(MINUTE - 1_000)
    act(() =>
      channel.send({ type: 'activity_created', activity: { ...entry(31), tenant_id: 't1' } })
    )
    await pass(10)
    calls = []
    await pass(MINUTE - 1_000)
    expect(calls).toEqual([])
    await pass(1_000)
    expect(calls).toEqual([1])
  })

  it.each([403, 404])('ends on a refused answer (%i) and says so', async (status) => {
    const h = await openPanel()
    refuse = status
    calls = []
    await pass(MINUTE)
    expect(calls).toEqual([1])
    expect(h.result.current.error).toMatchObject({ statusCode: status })
    await pass(10 * MINUTE)
    expect(calls).toEqual([1])
    refuse = null
    act(() => h.result.current.onPanelOpen(true))
    await pass(10)
    expect(h.result.current.error).toBeUndefined()
  })

  it('tries again a minute after a server error', async () => {
    const h = await openPanel()
    refuse = 500
    calls = []
    await pass(2 * MINUTE)
    expect(calls).toEqual([1, 1])
    expect(h.result.current.error).toBeUndefined()
  })
})
