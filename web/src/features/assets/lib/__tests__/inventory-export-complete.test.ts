/**
 * The CSV of the inventory holds every asset the filters match. The API's page
 * numbers and totals stop at 10,000, so a walk by page number ended there
 * without a word.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'

const getMock = vi.hoisted(() => vi.fn())
vi.mock('@/lib/api/client', () => ({ get: getMock, post: vi.fn() }))
const saved = vi.hoisted(() => vi.fn())
vi.mock('@/hooks/use-csv-export', () => ({ exportToCsv: saved }))
const order = vi.hoisted(() => [] as string[])
vi.mock('sonner', () => ({
  toast: {
    warning: (m: string) => order.push(m),
    error: (m: string) => order.push(m),
    success: vi.fn(),
  },
}))

import { exportInventory, sortLikeList } from '../inventory-export'
import { exportFailedText } from '@/features/shared/lib/export-result'
import type { Asset } from '../../types'

const t = (_k: string, fallback = '', vars: Record<string, string | number> = {}) =>
  fallback.replace(/\{(\w+)\}/g, (_, v) => String(vars[v]))

/** The API over `ids` (newest first): page numbers and the total stop at 10,000. */
function serve(ids: number[], onRequest: (n: number) => void = () => {}) {
  let n = 0
  getMock.mockImplementation(async (url: string) => {
    onRequest(++n)
    const q = new URL(url, 'http://localhost').searchParams
    const per = Number(q.get('per_page'))
    const total = Math.min(ids.length, 10_000)
    let rows: number[]
    let next: string | undefined
    if (q.has('cursor')) {
      expect(q.get('sort')).toBe('-id')
      const after = q.get('cursor') ? Number(q.get('cursor')) : Infinity
      rows = ids.filter((id) => id < after).slice(0, per)
      next = rows.length === per ? String(rows.at(-1)) : undefined
    } else {
      const page = Number(q.get('page') ?? 1)
      rows = ids.slice((page - 1) * per, page * per)
    }
    return {
      data: rows.map((id) => ({ id: String(id), name: `a${id}`, type: 'domain' })),
      total,
      total_capped: ids.length > total,
      total_pages: Math.ceil(total / per),
      next_cursor: next,
    }
  })
}
const newestFirst = (n: number) => Array.from({ length: n }, (_, i) => n - i)
const savedIds = () => (saved.mock.calls[0][0] as Asset[]).map((a) => Number(a.id))

describe('exportInventory', () => {
  beforeEach(() => {
    getMock.mockReset()
    order.length = 0
    saved.mockReset().mockImplementation(() => order.push('file'))
  })

  it('holds every asset when more than 10,000 match', async () => {
    serve(newestFirst(10_001))
    await exportInventory({}, null, t)
    expect(new Set(savedIds()).size).toBe(10_001)
    expect(saved.mock.calls[0][2]).toBe('assets')
    expect(order).toEqual(['file'])
  })

  it('neither repeats nor drops an asset when others come and go meanwhile', async () => {
    const ids = newestFirst(1000)
    serve(ids, (n) => {
      if (n === 3) ids.unshift(2000)
      if (n === 5) ids.splice(ids.indexOf(990), 1)
    })
    await exportInventory({}, null, t)
    expect([...savedIds()].sort((a, b) => a - b)).toEqual(
      Array.from({ length: 1000 }, (_, i) => i + 1)
    )
  })

  it('says before the download, and in the file name, that it stopped at 50,000', async () => {
    serve(newestFirst(50_001))
    await exportInventory({}, null, t)
    expect(savedIds()).toHaveLength(50_000)
    expect(saved.mock.calls[0][2]).toBe('assets-first-50000')
    expect(order).toEqual([
      'This file stops at row 50,000. Narrow the filters to export the rest.',
      'file',
    ])
  })

  it('claims no limit when exactly 50,000 match', async () => {
    serve(newestFirst(50_000))
    await exportInventory({}, null, t)
    expect(savedIds()).toHaveLength(50_000)
    expect(order).toEqual(['file'])
  })

  it('saves no file when a page fails, and says how far it came', async () => {
    serve(newestFirst(10_500), (n) => {
      if (n === 43) throw new Error('boom')
    })
    const error = await exportInventory({}, null, t).then(
      () => null,
      (e: unknown) => e
    )
    expect(saved).not.toHaveBeenCalled()
    expect(exportFailedText(t, error, 'Could not export assets')).toBe(
      'The export stopped at row 4,200 of 10,000+. No file was saved. Try again.'
    )
  })
})

describe('sortLikeList', () => {
  const row = (name: string, riskScore: number, criticality: string) =>
    ({ name, riskScore, criticality }) as Asset
  const rows = [row('b', 5, 'low'), row('c', 9, 'critical'), row('a', 5, 'high')]
  const names = (sort?: string) => sortLikeList(rows, sort).map((r) => r.name)

  it('orders the file as the list on screen', () => {
    expect(names('-risk_score,name')).toEqual(['c', 'a', 'b'])
    expect(names('-criticality')).toEqual(['c', 'a', 'b'])
    expect(names('name')).toEqual(['a', 'b', 'c'])
    expect(names()).toEqual(['b', 'c', 'a'])
  })
})
