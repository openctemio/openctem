/**
 * The tab's number, the "N reasons need work" line and the reasons list read
 * one request: GET /assets/attention/summary.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { renderHook, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'
import { SWRConfig } from 'swr'

const api = vi.hoisted(() => ({ get: vi.fn() }))
vi.mock('@/lib/api/client', () => ({ get: api.get }))

import {
  ATTENTION_SUMMARY_KEY,
  refreshAttentionCounts,
  useAttentionSummary,
} from '../use-attention-count'

const SUMMARY = {
  validate_primary: { count: 0 },
  decide_monitoring: { count: 462 },
  unscanned: { count: 10000, capped: true },
  no_owner: { count: 549 },
  context: { count: 0 },
  relationships: { count: 12 },
  duplicates: { count: 3 },
}
const ALL = new Set(Object.keys(SUMMARY))

function wrapper(cache: Map<string, unknown> = new Map()) {
  return function Wrapper({ children }: { children: ReactNode }) {
    return (
      <SWRConfig value={{ provider: () => cache as never, dedupingInterval: 0 }}>
        {children}
      </SWRConfig>
    )
  }
}

beforeEach(() => {
  api.get.mockReset()
  api.get.mockResolvedValue(SUMMARY)
})

describe('useAttentionSummary', () => {
  it('reads every reason from one request', async () => {
    const { result } = renderHook(() => useAttentionSummary(ALL), { wrapper: wrapper() })
    expect(result.current.withWork).toBeUndefined()
    await waitFor(() => expect(result.current.withWork).toBe(5))
    expect(api.get).toHaveBeenCalledTimes(1)
    expect(api.get).toHaveBeenCalledWith(ATTENTION_SUMMARY_KEY)
    expect(result.current.counts.decide_monitoring).toEqual({ count: 462, capped: false })
    expect(result.current.counts.unscanned).toEqual({ count: 10000, capped: true })
    expect(result.current.counts.relationships).toEqual({ count: 12, capped: false })
  })

  it('leaves out a reason the reader may not open and does not count it as work', async () => {
    const visible = new Set(['no_owner', 'context'])
    const { result } = renderHook(() => useAttentionSummary(visible), { wrapper: wrapper() })
    await waitFor(() => expect(result.current.withWork).toBe(1))
    expect(Object.keys(result.current.counts).sort()).toEqual(['context', 'no_owner'])
  })

  it('has no count for a reason the server left out (module off)', async () => {
    const { relationships: _off, ...rest } = SUMMARY
    api.get.mockResolvedValue(rest)
    const { result } = renderHook(() => useAttentionSummary(ALL), { wrapper: wrapper() })
    await waitFor(() => expect(result.current.withWork).toBe(4))
    expect(result.current.counts.relationships).toBeUndefined()
  })

  it('tells an empty inventory from one with everything done', async () => {
    const zero = Object.fromEntries(Object.keys(SUMMARY).map((k) => [k, { count: 0 }]))
    api.get.mockResolvedValue({ ...zero, assets: { count: 0 } })
    const empty = renderHook(() => useAttentionSummary(ALL), { wrapper: wrapper() })
    await waitFor(() => expect(empty.result.current.withWork).toBe(0))
    expect(empty.result.current.noAssets).toBe(true)

    api.get.mockResolvedValue({ ...zero, assets: { count: 12 } })
    const done = renderHook(() => useAttentionSummary(ALL), { wrapper: wrapper() })
    await waitFor(() => expect(done.result.current.withWork).toBe(0))
    expect(done.result.current.noAssets).toBe(false)
  })

  it('sends nothing while disabled', () => {
    const { result } = renderHook(() => useAttentionSummary(ALL, false), { wrapper: wrapper() })
    expect(result.current).toEqual({
      counts: {},
      withWork: undefined,
      noAssets: false,
      failed: false,
    })
    expect(api.get).not.toHaveBeenCalled()
  })

  describe('cacheOnly', () => {
    it('shows the figures another page already holds and sends nothing', () => {
      const cache = new Map([[ATTENTION_SUMMARY_KEY, { data: SUMMARY }]])
      const { result } = renderHook(() => useAttentionSummary(ALL, true, { cacheOnly: true }), {
        wrapper: wrapper(cache),
      })
      expect(result.current.withWork).toBe(5)
      expect(api.get).not.toHaveBeenCalled()
    })

    it('shows nothing when the cache does not hold it', () => {
      const { result } = renderHook(() => useAttentionSummary(ALL, true, { cacheOnly: true }), {
        wrapper: wrapper(),
      })
      expect(result.current.withWork).toBeUndefined()
      expect(api.get).not.toHaveBeenCalled()
    })
  })
})

describe('refreshAttentionCounts', () => {
  it('re-reads the one summary', () => {
    const mutate = vi.fn()
    refreshAttentionCounts(mutate)
    expect(mutate).toHaveBeenCalledTimes(1)
    expect(mutate).toHaveBeenCalledWith(ATTENTION_SUMMARY_KEY)
  })
})
