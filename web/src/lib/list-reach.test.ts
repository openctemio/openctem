import { describe, expect, it } from 'vitest'
import { MAX_LIST_OFFSET, reachableRows } from './list-reach'

describe('reachableRows', () => {
  it('keeps a list the server can page through', () => {
    expect(reachableRows(9416)).toEqual({ rows: 9416, capped: false })
    expect(reachableRows(MAX_LIST_OFFSET)).toEqual({ rows: MAX_LIST_OFFSET, capped: false })
  })
  it('stops at the last page the server answers', () => {
    const { rows, capped } = reachableRows(13_575)
    expect(capped).toBe(true)
    for (const per of [10, 20, 25, 50, 75, 100]) {
      const lastPage = Math.ceil(rows / per)
      expect((lastPage - 1) * per).toBeLessThan(MAX_LIST_OFFSET)
    }
  })
})
