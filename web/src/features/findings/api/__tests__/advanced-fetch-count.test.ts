/**
 * An fq filter's list asks POST /findings/search for the same capped total,
 * and `count` never reaches the filter parser as if it were a condition.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'

const post = vi.hoisted(() => vi.fn())
const parse = vi.hoisted(() => vi.fn())
vi.mock('@/lib/api/client', () => ({ post }))
vi.mock('@/features/query/api/query-api', () => ({ queryApi: { parse } }))

import { fetchAdvancedFindings } from '../advanced-fetch'

beforeEach(() => {
  post.mockReset().mockResolvedValue({ data: [], total: 0 })
  parse
    .mockReset()
    .mockResolvedValue({ valid: true, document: { all: [] }, text: '', problems: [] })
})

describe('fetchAdvancedFindings', () => {
  it('passes count=capped to the search and not to the parser', async () => {
    await fetchAdvancedFindings('/api/v1/findings?fq=severity%3Ahigh&count=capped')
    expect(post.mock.calls[0][0]).toBe('/api/v1/findings/search?count=capped')
    expect(JSON.stringify(parse.mock.calls)).not.toContain('count')
  })

  it('asks for the exact total without it', async () => {
    await fetchAdvancedFindings('/api/v1/findings?fq=severity%3Ahigh')
    expect(post.mock.calls[0][0]).toBe('/api/v1/findings/search')
  })
})
