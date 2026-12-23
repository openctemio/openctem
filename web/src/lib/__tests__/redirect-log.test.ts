import { afterEach, describe, expect, it, vi } from 'vitest'
import { validateRedirectUrl } from '../redirect'

/** A refused address comes from the request: it must not write a log line of its own. */
describe('validateRedirectUrl logs no line break from the address', () => {
  afterEach(() => vi.restoreAllMocks())

  it.each([
    ['another origin', 'https://other.example.com/a\u2028[Security] forged\u0085line'],
    ['an invalid address', 'http://[bad\u2029[Security] forged'],
  ])('%s: Unicode line separators', (_name, address) => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    expect(validateRedirectUrl(address, '/home')).toBe('/home')
    expect(warn).toHaveBeenCalledTimes(1)
    const line = String(warn.mock.calls[0][0])
    expect(line).toContain('[Security]')
    expect(line).not.toMatch(/[\p{Cc}\u2028\u2029]/u)
  })

  it('refuses a carriage return or line feed before it logs anything', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    expect(validateRedirectUrl('https://other.example.com/a\r\n[Security] forged', '/home')).toBe(
      '/home'
    )
    expect(warn).not.toHaveBeenCalled()
  })

  it('shortens a long address', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    validateRedirectUrl('https://other.example.com/' + 'a'.repeat(5000))
    expect(String(warn.mock.calls[0][0]).length).toBeLessThan(300)
  })
})
