import { describe, expect, it } from 'vitest'
import { findingsCountLabel } from '../count-label'

// The fallback text with its parameters filled in, enough to read the sentence.
const t = (_key: string, fallback: string, params?: Record<string, string | number>) =>
  fallback
    .replace('{count, plural, one {# finding} other {# findings}}', `${params?.count} findings`)
    .replace('{total}', String(params?.total))
    .replace('{count}', String(params?.count))

describe('findingsCountLabel', () => {
  it('names the informational findings among the rows', () => {
    expect(findingsCountLabel(t, { total: 30, capped: false }, { total: 20, capped: false })).toBe(
      '30 findings, including 20 informational'
    )
  })

  it('says nothing about them when there are none or the list leaves them out', () => {
    expect(findingsCountLabel(t, { total: 10, capped: false })).toBe('10 findings')
    expect(findingsCountLabel(t, { total: 10, capped: false }, { total: 0, capped: false })).toBe(
      '10 findings'
    )
  })
})
