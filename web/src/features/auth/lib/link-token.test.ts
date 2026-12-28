import { afterEach, describe, expect, it } from 'vitest'

import { readPasswordLink } from './link-token'

// The emailed reset and setup links carry their token in the fragment; links
// sent earlier carried it in the query. Both work, and the token leaves the
// address bar at once.
describe('the token of a password link', () => {
  afterEach(() => window.history.replaceState(null, '', '/'))

  it('reads the fragment and removes it', () => {
    window.history.replaceState(null, '', '/reset-password#token=abc')
    expect(readPasswordLink().token).toBe('abc')
    expect(window.location.hash).toBe('')
  })

  it('still reads a query token from an older link and removes it', () => {
    window.history.replaceState(null, '', '/set-password?token=old')
    expect(readPasswordLink().token).toBe('old')
    expect(window.location.search).toBe('')
  })

  it('answers empty when the link has no token', () => {
    window.history.replaceState(null, '', '/reset-password')
    expect(readPasswordLink().token).toBe('')
  })
})

// server/docs/specs/sign-in-with-the-right-password.md, R1 to R4.
describe('readPasswordLink', () => {
  afterEach(() => window.history.replaceState(null, '', '/'))

  it('reads the token and the account address, and leaves neither in the address bar', () => {
    window.history.replaceState(
      null,
      '',
      '/reset-password#token=a-b_c&email=n%C3%A9%2Bx%40example.com'
    )
    expect(readPasswordLink()).toEqual({ token: 'a-b_c', email: 'né+x@example.com' })
    expect(window.location.href).toBe(`${window.location.origin}/reset-password`)
  })

  it('has no address for an older link, in the fragment or in the query', () => {
    window.history.replaceState(null, '', '/reset-password#token=abc')
    expect(readPasswordLink()).toEqual({ token: 'abc', email: '' })
    window.history.replaceState(null, '', '/set-password?token=old&email=a%40example.com')
    expect(readPasswordLink()).toEqual({ token: 'old', email: '' })
    expect(window.location.search).toBe('')
  })

  it('drops an address that is not one', () => {
    for (const bad of [
      '"><script>alert(1)</script>',
      'a@example.com, b@example.com',
      'x'.repeat(400) + '@example.com',
    ]) {
      window.history.replaceState(
        null,
        '',
        `/reset-password#token=abc&email=${encodeURIComponent(bad)}`
      )
      expect(readPasswordLink()).toEqual({ token: 'abc', email: '' })
    }
  })
})
