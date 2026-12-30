/**
 * The CSV of the inventory holds every asset the filters match. The API's page
 * numbers and totals stop at 10,000, so a walk by page number ended there
 * without a word.
 */
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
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

import { exportInventory, SORT_VALUE, sortLikeList } from '../inventory-export'
import { SORT_FIELDS } from '../inventory-url'
import { exportFailedText } from '@/features/shared/lib/export-result'
import type { TextOrder } from '../../hooks/use-assets'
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

/** The sortable fields of the list, as the API declares them. */
function apiSortFields(): string[] {
  const src = readFileSync(
    resolve(__dirname, '../../../../../../server/pkg/domain/assetlist/fields.go'),
    'utf8'
  )
  const constant = (v: string) =>
    v.startsWith('"')
      ? v.slice(1, -1)
      : (src.match(new RegExp(`\\b${v}\\s*= "([a-z_]+)"`))?.[1] ?? v)
  const found: string[] = []
  // `case "a", "b":` ... `nf.Sortable = true`
  for (const [, names, body] of src.matchAll(/^\t\tcase (.+):\n((?:\t{3}.*\n|\n)+)/gm))
    if (body.includes('nf.Sortable = true')) found.push(...names.split(', ').map(constant))
  // `filterspec.Field{Name: "a", ... Sortable: true`
  for (const field of src.split('filterspec.Field{Name: ').slice(1))
    if (/\bSortable: true/.test(field)) found.push(constant(field.slice(0, field.indexOf(','))))
  return found.sort()
}

describe('sortLikeList', () => {
  const row = (name: string, riskScore: number, criticality: string) =>
    ({ id: name, name, riskScore, criticality }) as Asset
  const rows = [row('b', 5, 'low'), row('c', 9, 'critical'), row('a', 5, 'high')]
  const names = (sort?: string, of = rows, order: TextOrder = 'bytes') =>
    sortLikeList(of, sort, order).map((r) => r.name)

  it('orders the file as the list on screen', () => {
    expect(names('-risk_score,name')).toEqual(['c', 'a', 'b'])
    expect(names('-criticality')).toEqual(['c', 'a', 'b'])
    expect(names('name')).toEqual(['a', 'b', 'c'])
  })

  it('knows every field the API sorts assets by, and every column that sorts', () => {
    const fields = apiSortFields()
    expect(fields).toEqual(expect.arrayContaining(['id', 'name', 'finding_count', 'provider']))
    expect(Object.keys(SORT_VALUE).sort()).toEqual(fields)
    expect(fields).toEqual(expect.arrayContaining(Object.values(SORT_FIELDS)))
  })

  it('orders names as the database of the list does, by bytes or by language', () => {
    const of = ['z', 'đèn', 'Web', 'e', 'an', 'ấn', 'app', 'a-p', 'a_p', '9', '10', '𝒜', '｡'].map(
      (n) => row(n, 0, 'low')
    )
    // As PostgreSQL reads them with the image we ship.
    const bytes = ['10', '9', 'Web', 'a-p', 'a_p', 'an', 'app', 'e', 'z', 'đèn', 'ấn', '｡', '𝒜']
    expect(names('name', of)).toEqual(bytes)
    expect(names('-name', of)).toEqual([...bytes].reverse())
    const words = names('name', of, 'language').filter((n) => /^[\p{L}]{1,3}$/u.test(n))
    expect(words.filter((n) => n !== '𝒜')).toEqual(['an', 'ấn', 'app', 'đèn', 'e', 'Web', 'z'])
  })

  it('takes the text order from the first page of the walk', async () => {
    for (const [order, want] of [
      ['bytes', ['B', 'a']],
      ['language', ['a', 'B']],
      [undefined, ['B', 'a']],
    ] as const) {
      saved.mockClear()
      getMock.mockReset().mockResolvedValue({
        data: ['a', 'B'].map((name) => ({ id: name, name, type: 'domain' })),
        total: 2,
        text_order: order,
      })
      await exportInventory({ sort: 'name' }, null, t)
      expect((saved.mock.calls[0][0] as Asset[]).map((a) => a.name)).toEqual(want)
    }
  })

  it('orders equal rows by id, as the list does, whatever the direction', () => {
    const of = [row('3', 5, 'low'), row('1', 5, 'low'), row('2', 5, 'low')]
    expect(names('risk_score', of)).toEqual(['1', '2', '3'])
    expect(names('-risk_score', of)).toEqual(['1', '2', '3'])
  })

  it('puts a row without a value where the list does', () => {
    const at = (name: string, provider?: string, lastSyncedAt?: string) =>
      ({ id: name, name, provider, lastSyncedAt }) as Asset
    const of = [at('none'), at('one', 'aws', '2026-01-01T00:00:00Z')]
    expect(names('provider', of)).toEqual(['one', 'none'])
    expect(names('-provider', of)).toEqual(['none', 'one'])
    expect(names('-last_synced', of)).toEqual(['one', 'none'])
  })
})
