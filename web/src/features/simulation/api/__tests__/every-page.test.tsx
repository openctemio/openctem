/** The validation lists count, filter and average in the browser, so they need every row. */
import { renderHook, waitFor } from '@testing-library/react'
import { SWRConfig } from 'swr'
import { beforeEach, expect, it, vi } from 'vitest'

const TOTAL = 230
const asked = vi.hoisted(() => [] as string[])
vi.mock('@/lib/api/client', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/client')>()),
  get: async (url: string) => {
    asked.push(url)
    const q = new URL(url, 'http://localhost').searchParams
    const size = Number(q.get('per_page') ?? 20)
    const from = (Number(q.get('page') ?? 1) - 1) * size
    const data = Array.from({ length: Math.max(0, Math.min(size, TOTAL - from)) }, (_, i) => ({
      id: `row${from + i}`,
    }))
    return { data, total: TOTAL, page: 1, per_page: size, total_pages: Math.ceil(TOTAL / size) }
  },
}))

import { useControlTests, useSimulations } from '../use-simulation-api'

const wrapper = ({ children }: { children: React.ReactNode }) => (
  <SWRConfig value={{ provider: () => new Map() }}>{children}</SWRConfig>
)

beforeEach(() => {
  asked.length = 0
})

it('loads every simulation, not the first 50', async () => {
  const { result } = renderHook(() => useSimulations(), { wrapper })
  await waitFor(() => expect(result.current.data).toBeDefined())
  expect(new Set(result.current.data!.data.map((s) => s.id)).size).toBe(TOTAL)
  expect(result.current.data!.total).toBe(TOTAL)
})

it('loads every control test, not the first 100', async () => {
  const { result } = renderHook(() => useControlTests({ status: 'fail' }), { wrapper })
  await waitFor(() => expect(result.current.data).toBeDefined())
  expect(new Set(result.current.data!.data.map((c) => c.id)).size).toBe(TOTAL)
  expect(asked.every((url) => url.includes('status=fail'))).toBe(true)
})

it('asks nothing while the module is off', () => {
  renderHook(() => [useSimulations({ enabled: false }), useControlTests({ enabled: false })], {
    wrapper,
  })
  expect(asked).toEqual([])
})
