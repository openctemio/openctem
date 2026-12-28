import { describe, expect, it, vi } from 'vitest'

import { item } from '../../__tests__/fixtures'
import type { SeriousItem } from '../../types'
import { nextSerious } from '../serious-queue'

const f = (n: number): SeriousItem => ({
  ...item(`f${String(n).padStart(4, '0')}`),
  group: 'g',
  answer: 'likely_false_positive',
})

/** The server's list: only what still waits, in a fixed order. */
const server = (waiting: SeriousItem[]) =>
  vi.fn(async (page: number) => ({
    items: waiting.slice((page - 1) * 100, page * 100),
    total: waiting.length,
    page,
    per_page: 100,
  }))

/** Walks the whole list, deciding what `decides` says. */
async function walk(count: number, decides: (n: number) => boolean) {
  let waiting = Array.from({ length: count }, (_, n) => f(n))
  const shown: SeriousItem[] = []
  const decided = new Set<string>()
  for (;;) {
    const { items } = await nextSerious(server(waiting), shown, decided)
    if (items.length === 0) return shown.map((x) => x.finding_id)
    for (const x of items) {
      shown.push(x)
      if (decides(shown.length)) decided.add(x.finding_id)
    }
    waiting = waiting.filter((x) => !decided.has(x.finding_id))
  }
}

describe('nextSerious', () => {
  it.each([
    ['all decided', () => true],
    ['all left for later', () => false],
    ['every third left', (n: number) => n % 3 !== 0],
  ])('shows each of 450 findings once: %s', async (_, decides) => {
    const ids = await walk(450, decides)
    expect(ids).toHaveLength(450)
    expect(new Set(ids).size).toBe(450)
  })

  it('an empty list ends', async () => {
    expect(await nextSerious(server([]), [], new Set())).toEqual({ items: [], total: 0 })
  })

  it('a page that others emptied is not the end while more follow', async () => {
    const all = Array.from({ length: 150 }, (_, n) => f(n))
    // Somebody else decided nothing, this person saw the first 100 and one was re-opened.
    const { items } = await nextSerious(
      server(all),
      all.slice(0, 100),
      new Set([all[0].finding_id])
    )
    expect(items).toHaveLength(50)
  })
})
