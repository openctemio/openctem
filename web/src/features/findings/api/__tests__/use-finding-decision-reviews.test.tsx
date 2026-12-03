/**
 * The "Needs a second look" read asks for one URL, the one the finding view
 * primes: no trailing slash (the web server would redirect it into a second
 * request), and nothing without an organization or a finding.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest'
import { renderHook, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'
import { SWRConfig } from 'swr'
import { useFindingDecisionReviews } from '../use-findings-api'

const mockGet = vi.fn()
vi.mock('@/lib/api/client', () => ({
  get: (...a: unknown[]) => mockGet(...a),
  post: vi.fn(),
  put: vi.fn(),
  del: vi.fn(),
  patch: vi.fn(),
}))

let mockTenant: { id: string } | null = { id: 't-1' }
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: mockTenant }),
}))

function wrapper({ children }: { children: ReactNode }) {
  return (
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{children}</SWRConfig>
  )
}

describe('useFindingDecisionReviews', () => {
  beforeEach(() => {
    mockGet.mockReset()
    mockGet.mockResolvedValue({ items: [] })
    mockTenant = { id: 't-1' }
  })

  it('reads the view-primed URL, without a trailing slash', async () => {
    renderHook(() => useFindingDecisionReviews('f-1'), { wrapper })
    await waitFor(() => expect(mockGet).toHaveBeenCalledTimes(1))
    expect(mockGet.mock.calls[0][0]).toBe('/api/v1/findings/f-1/decision-reviews')
  })

  it('sends nothing without an organization or a finding', async () => {
    mockTenant = null
    renderHook(() => useFindingDecisionReviews('f-1'), { wrapper })
    mockTenant = { id: 't-1' }
    renderHook(() => useFindingDecisionReviews(undefined), { wrapper })
    await new Promise((r) => setTimeout(r, 20))
    expect(mockGet).not.toHaveBeenCalled()
  })
})
