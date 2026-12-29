/**
 * An answer without counts (the server ran out of time) is kept for a minute:
 * opening the page again does not start the same slow count. Refresh asks
 * again. (The hook's dedupingInterval does this; SWR times it from the answer.)
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, renderHook, waitFor } from '@testing-library/react'

const get = vi.fn()
vi.mock('@/lib/api/client', () => ({ get: (url: string) => get(url) }))
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => ({ currentTenant: { id: 't' } }) }))

import { refreshFindingQuickViews, useFindingQuickViews } from '../use-quick-views'

const uncounted = { views: [{ key: 'my_queue', params: 'state=open' }] }

// One cache for the whole app, so each test reads its own view key.
const open = async (view: string) => {
  const hook = renderHook(() => useFindingQuickViews(true, undefined, [view]))
  await waitFor(() => expect(hook.result.current.data).toEqual(uncounted))
  hook.unmount()
}

describe('quick view counts that did not come in time', () => {
  beforeEach(() => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    get.mockReset()
    get.mockResolvedValue(uncounted)
  })
  afterEach(() => vi.useRealTimers())

  it('are not asked for again for a minute, then are', async () => {
    await open('minute')
    await act(() => vi.advanceTimersByTimeAsync(55_000))
    await open('minute')
    expect(get).toHaveBeenCalledTimes(1)

    await act(() => vi.advanceTimersByTimeAsync(10_000))
    await open('minute')
    await waitFor(() => expect(get).toHaveBeenCalledTimes(2))
  })

  it('are asked for again at once on refresh', async () => {
    const hook = renderHook(() => useFindingQuickViews(true, undefined, ['refresh']))
    await waitFor(() => expect(hook.result.current.data).toEqual(uncounted))
    await act(async () => {
      await refreshFindingQuickViews()
    })
    await waitFor(() => expect(get).toHaveBeenCalledTimes(2))
  })
})
