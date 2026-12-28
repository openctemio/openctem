/**
 * Which practices hold findings is a request of its own
 * (GET /findings?per_page=1&include=practice_counts):
 * - it waits until the caller enables it, after the rows
 * - every page and sort of a filter shares one request
 * - an fq filter (POST /findings/search) has no counts
 * - no answer and a failed one leave the counts unknown
 */

import { describe, it, expect, vi, beforeEach } from 'vitest'
import { renderHook, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'
import { SWRConfig } from 'swr'
import { usePracticeCounts } from '../use-practice-counts'
import type { FindingApiFilters } from '../finding-api.types'

const mockGet = vi.fn()
vi.mock('@/lib/api/client', () => ({
  get: (...a: unknown[]) => mockGet(...a),
  post: vi.fn(),
  put: vi.fn(),
  patch: vi.fn(),
  del: vi.fn(),
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't-1' } }),
}))

const answer = {
  data: [],
  total: 7,
  page: 1,
  per_page: 1,
  total_pages: 7,
  practice_counts: {
    total: 7,
    vulnerabilities: 4,
    practices: [
      { practice: 'infra', count: 4 },
      { practice: 'compliance', count: 3 },
    ],
  },
}

const base: FindingApiFilters = { severities: ['high'], practice_not: 'compliance', per_page: 25 }

function setup(filters: FindingApiFilters, enabled = true) {
  const cache = new Map()
  const wrapper = ({ children }: { children: ReactNode }) => (
    <SWRConfig value={{ provider: () => cache }}>{children}</SWRConfig>
  )
  return renderHook((p) => usePracticeCounts(p.filters, { enabled: p.enabled }), {
    wrapper,
    initialProps: { filters, enabled },
  })
}

describe('usePracticeCounts', () => {
  beforeEach(() => {
    mockGet.mockReset()
    mockGet.mockResolvedValue(answer)
  })

  it('asks for one row with the counts, only once enabled', async () => {
    const { result, rerender } = setup(base, false)
    expect(mockGet).not.toHaveBeenCalled()
    rerender({ filters: base, enabled: true })
    await waitFor(() => expect(result.current?.byPractice.infra).toBe(4))
    expect(result.current?.vulnerabilities).toBe(4)
    const url = String(mockGet.mock.calls[0][0])
    expect(url).toContain('include=practice_counts')
    expect(url).toContain('per_page=1')
    expect(url).toContain('count=capped')
  })

  it('asks once for every page and sort of a filter', async () => {
    const { result, rerender } = setup({ ...base, page: 1 })
    await waitFor(() => expect(result.current?.total).toBe(7))
    rerender({ filters: { ...base, page: 3, sort: '-created_at' }, enabled: true })
    expect(result.current?.total).toBe(7)
    expect(mockGet).toHaveBeenCalledTimes(1)
  })

  it('has no counts for an fq filter', () => {
    const { result } = setup({ ...base, fq: 'severity:high' })
    expect(result.current).toBeUndefined()
    expect(mockGet).not.toHaveBeenCalled()
  })

  it('leaves the counts unknown when the server answers without them', async () => {
    mockGet.mockResolvedValue({ ...answer, practice_counts: undefined })
    const { result } = setup(base)
    await waitFor(() => expect(mockGet).toHaveBeenCalled())
    expect(result.current).toBeUndefined()
  })
})
