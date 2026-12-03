import { describe, expect, it } from 'vitest'
import { readPage } from '../vuln-list'

const read = (q: string) => readPage(new URLSearchParams(q))

describe('readPage', () => {
  it('reads the page and a known size', () => {
    expect(read('page=3&per_page=50')).toEqual({ page: 3, perPage: 50 })
    expect(read('')).toEqual({ page: 1, perPage: 25 })
    expect(read('page=-2&per_page=7')).toEqual({ page: 1, perPage: 25 })
  })

  it('stops at the deepest page the server answers (first row before 10,000)', () => {
    // The server refuses page 401 of 25 rows ("page is too deep").
    expect(read('page=401')).toEqual({ page: 400, perPage: 25 })
    expect(read('page=9999&per_page=100')).toEqual({ page: 100, perPage: 100 })
    expect(read('page=400')).toEqual({ page: 400, perPage: 25 })
  })
})
