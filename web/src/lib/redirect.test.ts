import { afterEach, describe, expect, it, vi } from 'vitest'

import { validateRedirectUrl } from './redirect'

// App origin in tests is http://localhost:3000 (see src/test/setup.ts).

describe('validateRedirectUrl', () => {
  it('allows safe internal paths', () => {
    expect(validateRedirectUrl('/dashboard')).toBe('/dashboard')
    expect(validateRedirectUrl('/profile?tab=settings')).toBe('/profile?tab=settings')
    expect(validateRedirectUrl('/a/b#frag')).toBe('/a/b#frag')
  })

  it('blocks plain external and protocol-relative redirects', () => {
    expect(validateRedirectUrl('https://evil.com')).toBe('/')
    expect(validateRedirectUrl('//evil.com')).toBe('/')
    expect(validateRedirectUrl('/\\evil.com')).toBe('/')
    expect(validateRedirectUrl('/javascript:alert(1)')).toBe('/')
  })

  // Regression: open redirect via embedded control characters. Browsers strip
  // tab/newline/CR while parsing the navigation target, so these collapse to a
  // protocol-relative external URL after validation.
  it('blocks control-character bypasses (tab/newline/CR)', () => {
    expect(validateRedirectUrl('/\t/evil.com')).toBe('/')
    expect(validateRedirectUrl('/\n/evil.com')).toBe('/')
    expect(validateRedirectUrl('/\r/evil.com')).toBe('/')
    expect(validateRedirectUrl('/\u0000/evil.com')).toBe('/')
  })

  // Regression: a same-origin absolute URL whose path is protocol-relative
  // ("https://app//evil.com" -> pathname "//evil.com").
  it('blocks same-origin URLs with a protocol-relative path', () => {
    expect(validateRedirectUrl('http://localhost:3000//evil.com')).toBe('/')
    expect(validateRedirectUrl('http://localhost:3000/\\evil.com')).toBe('/')
  })

  // The router and the browser read the value again as an address and may keep
  // only its path: that path must name this site as well.
  it.each([
    ['/..//other.example/a'],
    ['/.//other.example'],
    ['/users/..//other.example'],
    ['/%2e%2e//other.example'],
    ['/%2E%2E//other.example'],
    ['/users/%2e%2E//other.example?x=1'],
    ['/..///other.example'],
    ['/login/..//other.example'],
    ['/../\\other.example'],
    ['http://localhost:3000/..//other.example'],
  ])('returns the default for %j', (raw) => {
    expect(validateRedirectUrl(raw)).toBe('/')
  })

  it.each([
    ['/findings?q=a%2Fb&page=2#top'],
    ['/findings?path=/../x//y'],
    ['/assets//a-1'],
    ['/organizations/../users?tab=roles'],
    ['/invitations/abc-1'],
  ])('keeps %j as it is', (raw) => {
    expect(validateRedirectUrl(raw)).toBe(raw)
  })

  it('reduces a same-origin absolute URL to its safe path', () => {
    expect(validateRedirectUrl('http://localhost:3000/settings?x=1')).toBe('/settings?x=1')
  })

  it('returns the default for empty input', () => {
    expect(validateRedirectUrl('')).toBe('/')
    expect(validateRedirectUrl(null)).toBe('/')
    expect(validateRedirectUrl(undefined)).toBe('/')
    expect(validateRedirectUrl('/x', '/')).toBe('/x')
  })
})

describe('validateRedirectUrl when the app address is set without a scheme', () => {
  afterEach(() => {
    vi.unstubAllEnvs()
    vi.resetModules()
  })

  it('still opens a page of this site and nothing else', async () => {
    vi.stubEnv('NEXT_PUBLIC_APP_URL', 'app.example.com')
    vi.resetModules()
    const fresh = await import('./redirect')
    expect(fresh.validateRedirectUrl('/findings?page=2')).toBe('/findings?page=2')
    expect(fresh.validateRedirectUrl('/..//other.example')).toBe('/')
  })
})
