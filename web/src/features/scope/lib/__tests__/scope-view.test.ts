import { describe, expect, it } from 'vitest'
import { parseScopeView, scopeViewHref } from '../scope-view'

describe('parseScopeView', () => {
  it('reads the four views', () => {
    expect(parseScopeView('in')).toBe('in')
    expect(parseScopeView('out')).toBe('out')
    expect(parseScopeView('undecided')).toBe('undecided')
    expect(parseScopeView('waiting')).toBe('waiting')
  })

  it('opens the right view from older links', () => {
    expect(parseScopeView('entries')).toBe('in')
    expect(parseScopeView('targets')).toBe('in')
    expect(parseScopeView('exclusions')).toBe('out')
    expect(parseScopeView('approvals')).toBe('waiting')
  })

  it('falls back to In scope for anything else', () => {
    expect(parseScopeView(null)).toBe('in')
    expect(parseScopeView(undefined)).toBe('in')
    expect(parseScopeView('')).toBe('in')
    expect(parseScopeView('proof')).toBe('in')
    expect(parseScopeView('__proto__')).toBe('in')
    expect(parseScopeView('toString')).toBe('in')
  })
})

describe('scopeViewHref', () => {
  it('leaves the default view out of the address', () => {
    expect(scopeViewHref('in')).toBe('/scope')
    expect(scopeViewHref('in', { q: '*.example.com' })).toBe('/scope?q=*.example.com')
  })

  it('names the other views and drops empty params', () => {
    expect(scopeViewHref('out', { q: 'a.example.com', status: undefined })).toBe(
      '/scope?view=out&q=a.example.com'
    )
    expect(scopeViewHref('waiting')).toBe('/scope?view=waiting')
  })
})
