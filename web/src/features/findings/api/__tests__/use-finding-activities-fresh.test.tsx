/** Opening the panel reads the newest activities, not the ones read before. */
import { describe, expect, it, vi } from 'vitest'
import { renderHook, waitFor } from '@testing-library/react'
import { SWRConfig } from 'swr'
import type { ReactNode } from 'react'

const get = vi.hoisted(() => vi.fn())
vi.mock('@/lib/api/client', () => ({ get }))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1' } }),
}))
import { useFindingActivitiesInfinite } from '../use-finding-activities-api'

const page = (...ids: string[]) => ({
  data: ids.map((id) => ({
    id,
    finding_id: 'f1',
    activity_type: 'ai_triage_requested',
    actor_type: 'user',
    changes: {},
    created_at: '2026-12-26T07:15:54Z',
  })),
  total: ids.length,
  page: 1,
  page_size: 20,
  total_pages: 1,
})

describe('useFindingActivitiesInfinite', () => {
  it('reads the first page again when it is opened again', async () => {
    const cache = new Map()
    const wrapper = ({ children }: { children: ReactNode }) => (
      <SWRConfig value={{ provider: () => cache, dedupingInterval: 0 }}>{children}</SWRConfig>
    )
    get.mockResolvedValueOnce(page('a')).mockResolvedValue(page('b', 'a'))
    const first = renderHook(() => useFindingActivitiesInfinite('f1'), { wrapper })
    await waitFor(() => expect(first.result.current.activities).toHaveLength(1))
    first.unmount()
    const again = renderHook(() => useFindingActivitiesInfinite('f1'), { wrapper })
    await waitFor(() =>
      expect(again.result.current.activities.map((a) => a.id)).toEqual(['b', 'a'])
    )
  })
})
