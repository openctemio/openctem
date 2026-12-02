/**
 * The ownership decisions on many assets: one menu (Ours, Watch only, Ours on
 * third-party infrastructure, Not ours), only with assets:write; Not ours
 * asks first with the count; every asset is sent in batches of the
 * endpoint's limit (never cut); assets outside the caller's data scope are
 * reported, not counted as done.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { act, render, renderHook, screen } from '@testing-library/react'

const state = vi.hoisted(() => ({
  canWrite: true,
  calls: [] as { ids: string[]; state: string }[],
  notFound: [] as string[],
}))

vi.mock('@/lib/permissions', () => ({
  Permission: { AssetsWrite: 'assets:write', ScopeDelete: 'scope:delete' },
  usePermissions: () => ({ can: (p: string) => p === 'assets:write' && state.canWrite }),
}))
vi.mock('@/features/attack-surface/hooks/use-easm-review', () => ({
  MAX_DECISION_BATCH: 2,
  useDecideReviewBatch: () => ({
    saving: false,
    decide: async (ids: string[], s: string) => {
      state.calls.push({ ids, state: s })
      return {
        decided: ids.filter((i) => !state.notFound.includes(i)),
        not_found: ids.filter((i) => state.notFound.includes(i)),
      }
    },
  }),
}))
const toast = vi.hoisted(() => ({
  success: vi.fn(),
  warning: vi.fn(),
  error: vi.fn(),
  info: vi.fn(),
}))
vi.mock('sonner', () => ({ toast }))

import { useAttributionBulkDecisions } from '../attribution-bulk-decisions'

beforeEach(() => {
  state.canWrite = true
  state.calls = []
  state.notFound = []
  Object.values(toast).forEach((f) => f.mockClear())
})

describe('useAttributionBulkDecisions', () => {
  it('offers every decision but the excluded one, Not ours last and set apart', () => {
    const { result } = renderHook(() =>
      useAttributionBulkDecisions({ ids: ['a'], exclude: ['monitor_only'], onDone: vi.fn() })
    )
    const items = result.current.items(['a']) as { id: string; section?: string }[]
    expect(items.map((i) => i.id)).toEqual([
      'decision-confirmed',
      'decision-dependency',
      'decision-rejected',
    ])
    expect(items.at(-1)!.section).toBe('reject')
  })

  it('draws nothing without assets:write', () => {
    state.canWrite = false
    const { result } = renderHook(() =>
      useAttributionBulkDecisions({ ids: ['a'], onDone: vi.fn() })
    )
    expect(result.current.available).toBe(false)
    expect(result.current.items(['a'])).toEqual([])
    expect(result.current.actions).toBeNull()
  })

  it('sends every asset in batches of the endpoint limit and reports what was out of reach', async () => {
    state.notFound = ['e']
    const onDone = vi.fn()
    const { result } = renderHook(() => useAttributionBulkDecisions({ ids: [], onDone }))
    await act(() => result.current.apply(['a', 'b', 'c', 'd', 'e'], 'monitor_only'))
    expect(state.calls.map((c) => c.ids)).toEqual([['a', 'b'], ['c', 'd'], ['e']])
    expect(toast.success).toHaveBeenCalledTimes(1)
    expect(toast.warning).toHaveBeenCalledTimes(1)
    expect(onDone).toHaveBeenCalled()
  })

  it('Not ours asks first with the count, and decides only on confirm', async () => {
    const onDone = vi.fn()
    function Harness() {
      const d = useAttributionBulkDecisions({ ids: ['a', 'b', 'c'], onDone })
      return (
        <>
          <button
            type="button"
            onClick={() =>
              (d.items(['a', 'b', 'c']).at(-1) as { onSelect?: () => void }).onSelect?.()
            }
          >
            reject
          </button>
          {d.dialogs}
        </>
      )
    }
    render(<Harness />)
    await act(async () => screen.getByRole('button', { name: 'reject' }).click())
    expect(state.calls).toEqual([])
    expect(screen.getByText('Mark 3 assets as not ours?')).toBeInTheDocument()
    await act(async () => screen.getByRole('button', { name: 'Mark 3 as not ours' }).click())
    expect(state.calls).toEqual([
      { ids: ['a', 'b'], state: 'rejected' },
      { ids: ['c'], state: 'rejected' },
    ])
  })
})
