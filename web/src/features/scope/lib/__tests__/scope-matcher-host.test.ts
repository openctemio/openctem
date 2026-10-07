import { describe, expect, it } from 'vitest'
import { hostOf, matchDomain } from '../scope-matcher'

// The web matcher must agree with the API (RFC-054 §4.1, research/63 PR0).
describe('hostOf', () => {
  it.each([
    ['example.com.vn:443:tcp', 'example.com.vn'],
    ['example.com.vn:443/tcp', 'example.com.vn'],
    ['https://Shop.example.com.vn/x', 'shop.example.com.vn'],
    ['example.com.vn:8443/admin', 'example.com.vn'],
    ['example.com.vn.', 'example.com.vn'],
    ['[2001:db8::1]:443/tcp', '2001:db8::1'],
    ['2001:db8::1:443:tcp', '2001:db8::1'],
    ['2001:db8::1', '2001:db8::1'],
    ['203.0.113.0/24', '203.0.113.0/24'],
    ['10.0.0.5:22:tcp', '10.0.0.5'],
  ])('%s -> %s', (input, want) => {
    expect(hostOf(input)).toBe(want)
  })
})

describe('matchDomain', () => {
  it('a wildcard covers its apex and every name below it', () => {
    expect(matchDomain('*.example.com.vn', 'example.com.vn')).toBe(true)
    expect(matchDomain('*.example.com.vn', 'a.b.example.com.vn')).toBe(true)
    expect(matchDomain('**.example.com.vn', 'example.com.vn.')).toBe(true)
    expect(matchDomain('*.example.com.vn', 'example.com.vn:443:tcp')).toBe(true)
    expect(matchDomain('*.example.com.vn', 'https://app.example.com.vn/login')).toBe(true)
  })
  it('an exact pattern is only that name', () => {
    expect(matchDomain('example.com.vn', 'example.com.vn')).toBe(true)
    expect(matchDomain('example.com.vn', 'app.example.com.vn')).toBe(false)
  })
  it('look-alikes do not match', () => {
    expect(matchDomain('*.example.com.vn', 'evilexample.com.vn')).toBe(false)
    expect(matchDomain('*.example.com.vn', 'example.com.vn.evil.net')).toBe(false)
  })
})
