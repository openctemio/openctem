import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { checkRefs, checkTypedRef, refMatch } from '../ref-rules'

// The same table the server's matcher is tested with.
const fixture = JSON.parse(
  readFileSync(
    resolve(__dirname, '../../../../../../server/pkg/domain/cirun/testdata/ref-rules.json'),
    'utf8'
  )
) as {
  admit: {
    case: string
    refs: string[]
    ref: string
    branch?: string
    admitted: boolean
    entry: string
  }[]
}

describe('ref rules, shared fixture', () => {
  it('has cases', () => expect(fixture.admit.length).toBeGreaterThan(20))
  for (const tc of fixture.admit) {
    it(tc.case, () => {
      expect(checkRefs(tc.refs, tc.ref, tc.branch)).toEqual({
        admitted: tc.admitted,
        entry: tc.admitted ? tc.entry : '',
      })
    })
  }
})

describe('glob details', () => {
  it('? and classes stay as Go reads them', () => {
    expect(refMatch('v?.0', 'v1.0')).toBe(true)
    expect(refMatch('v?.0', 'v/.0')).toBe(false)
    expect(refMatch('rel[0-9]', 'rel7')).toBe(true)
    expect(refMatch('rel[^0-9]', 'rel7')).toBe(false)
    expect(refMatch('a\\*b', 'a*b')).toBe(true)
    expect(refMatch('a\\*b', 'axb')).toBe(false)
  })
  it('a malformed pattern matches nothing', () => {
    expect(refMatch('feat[ure', 'feature')).toBe(false)
    expect(refMatch('x\\', 'x')).toBe(false)
  })
})

describe('checkTypedRef', () => {
  it('treats a plain name as a branch and a full ref as given', () => {
    expect(checkTypedRef(['feature/*'], ' feature/SDLCLAB-7-template-mr ')).toEqual({
      admitted: true,
      entry: 'feature/*',
    })
    expect(checkTypedRef(['refs/tags/v*'], 'refs/tags/v1.0').admitted).toBe(true)
    expect(checkTypedRef(['refs/tags/v*'], 'v1.0').admitted).toBe(false)
    expect(checkTypedRef(['main'], 'main2').admitted).toBe(false)
  })
})
