/**
 * A group's risk of 0 is explained by a request of its own. Until it answers,
 * and when it fails, the row never reads as "none found".
 */
import type { ReactNode } from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { renderHook, waitFor } from '@testing-library/react'
import { SWRConfig } from 'swr'

const get = vi.hoisted(() => vi.fn())
vi.mock('@/lib/api/client', () => ({ get }))

import { useNeverScanned } from '../api/use-never-scanned'
import { groupRiskScan } from '../lib/risk-scan'

const wrapper = ({ children }: { children: ReactNode }) => (
  <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0, shouldRetryOnError: false }}>
    {children}
  </SWRConfig>
)
const zero = [
  { id: 'a', riskScore: 0, assetCount: 3, findingCount: 0 },
  { id: 'b', riskScore: 0, assetCount: 2, findingCount: 0 },
]
const read = (rows: typeof zero, id?: string) =>
  renderHook(() => useNeverScanned('asset-groups', rows, id), { wrapper })
const kinds = (r: ReturnType<typeof read>) =>
  r.result.current.rows.map((g) => groupRiskScan(g).kind)

beforeEach(() => get.mockReset())

describe('useNeverScanned', () => {
  it('shows the rows at once and says not known yet until the counts arrive', async () => {
    let answer: (v: unknown) => void = () => {}
    get.mockReturnValue(new Promise((resolve) => (answer = resolve)))
    const r = read(zero)
    expect(kinds(r)).toEqual(['pending', 'pending'])
    answer({ counts: { a: 3, b: 0 } })
    await waitFor(() => expect(kinds(r)).toEqual(['never', 'allScanned']))
    expect(get.mock.calls).toEqual([['/api/v1/asset-groups/never-scanned']])
  })

  it('claims nothing when the counts cannot be read or leave a row out', async () => {
    get.mockRejectedValueOnce(new Error('500'))
    const failed = read(zero)
    await waitFor(() => expect(kinds(failed)).toEqual(['unknown', 'unknown']))
    get.mockResolvedValueOnce({ counts: { a: 0 } })
    const partial = read(zero)
    await waitFor(() => expect(kinds(partial)).toEqual(['allScanned', 'unknown']))
  })

  it('asks for one group on its own page, and nothing without a 0 to explain', async () => {
    get.mockResolvedValue({ counts: {} })
    read(zero, 'a')
    await waitFor(() => expect(get).toHaveBeenCalledWith('/api/v1/asset-groups/never-scanned?id=a'))
    get.mockClear()
    read([
      { id: 'a', riskScore: 40, assetCount: 3, findingCount: 0 },
      { id: 'b', riskScore: 0, assetCount: 3, findingCount: 1 },
      { id: 'c', riskScore: 0, assetCount: 0, findingCount: 0 },
    ])
    expect(get).not.toHaveBeenCalled()
  })
})
