/**
 * fetchAllAssets walks EVERY page so "Export" covers the whole filtered
 * dataset, not just the page rendered in the table (regression: export
 * previously only emitted the first page).
 */

import { describe, it, expect, vi, beforeEach, type Mock } from 'vitest'

vi.mock('@/lib/api/client', () => ({
  get: vi.fn(),
  post: vi.fn(),
  put: vi.fn(),
  del: vi.fn(),
}))

import { get } from '@/lib/api/client'
import { fetchAllAssets, fetchFirstAssets } from '../use-assets'

function pageResponse(page: string, count: number, total: number) {
  return {
    data: Array.from({ length: count }, (_, i) => ({
      id: `p${page}-${i}`,
      name: `asset-${page}-${i}`,
      type: 'domain',
    })),
    total,
    page: 1,
    per_page: 100,
    total_pages: Math.ceil(total / 100),
  }
}

describe('fetchAllAssets', () => {
  beforeEach(() => vi.clearAllMocks())

  it('follows the cursor to the last page', async () => {
    const pages: Record<string, { size: number; next?: string }> = {
      '': { size: 100, next: 'b' },
      b: { size: 100, next: 'c' },
      c: { size: 50 },
    }
    ;(get as Mock).mockImplementation(async (url: string) => {
      const cursor = new URLSearchParams(url.split('?')[1]).get('cursor') ?? 'none'
      return { ...pageResponse(cursor, pages[cursor].size, 250), next_cursor: pages[cursor].next }
    })

    const { assets, limited } = await fetchAllAssets({ search: 'x' })

    expect(assets).toHaveLength(250)
    expect(limited).toBe(false)
    expect(get).toHaveBeenCalledTimes(3)
    expect(new Set(assets.map((a) => a.id)).size).toBe(250)
  })

  it('passes the filters, the largest page and the order by id, and no page number', async () => {
    ;(get as Mock).mockResolvedValue(pageResponse('', 3, 3))

    await fetchAllAssets({
      search: 'db',
      tags: ['prod'],
      types: ['host'],
      page: 4,
      sort: '-risk_score',
    })

    const url = (get as Mock).mock.calls[0][0] as string
    const params = new URLSearchParams(url.split('?')[1])
    expect(params.get('q')).toBe('db')
    expect(params.get('tag')).toBe('prod')
    expect(params.get('type')).toBe('host')
    expect(params.get('per_page')).toBe('100')
    expect(params.get('sort')).toBe('-id')
    expect(params.get('cursor')).toBe('')
    expect(params.has('page')).toBe(false)
    expect(get).toHaveBeenCalledTimes(1)
  })
})

describe('fetchFirstAssets', () => {
  beforeEach(() => vi.clearAllMocks())

  it('takes the first ones in the order of the list and reads no further', async () => {
    ;(get as Mock).mockImplementation(async (url: string) => {
      const q = new URLSearchParams(url.split('?')[1])
      return { ...pageResponse(q.get('page') ?? '', 100, 10_000), total_capped: true }
    })
    const first = await fetchFirstAssets({ search: 'x', sort: 'name' }, 250)
    expect(first.assets).toHaveLength(250)
    expect(first).toMatchObject({ total: 10_000, totalCapped: true })
    expect(get).toHaveBeenCalledTimes(3)
    expect((get as Mock).mock.calls[0][0]).toContain('sort=name')
  })
})
