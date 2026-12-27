import { describe, expect, it } from 'vitest'

import { parseSortParam, toApiSort } from '../table-sort'

describe('toApiSort', () => {
  it('puts the newest first inside one value', () => {
    expect(toApiSort([{ id: 'severity', desc: true }])).toBe('severity,-created_at')
    expect(toApiSort([{ id: 'status', desc: true }])).toBe('-status,-created_at')
  })

  // The exact reverse of an order the database keeps: the first page reads a
  // few rows. With the newest first it reads every finding of that severity.
  it('reverses the whole order for the least severe first', () => {
    expect(toApiSort([{ id: 'severity', desc: false }])).toBe('-severity,created_at')
  })

  it('reads back what it writes', () => {
    for (const desc of [true, false])
      for (const id of ['severity', 'priorityClass', 'source', 'status', 'createdAt', 'slaStatus'])
        expect(parseSortParam(toApiSort([{ id, desc }]) ?? '')).toEqual([{ id, desc }])
  })
})
