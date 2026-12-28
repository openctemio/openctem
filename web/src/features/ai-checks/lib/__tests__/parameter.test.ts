import { describe, expect, it } from 'vitest'

import { parameterLabel } from '../parameter'

const t = (_k: string, fallback: string, vars?: Record<string, string | number>) =>
  fallback.replace(/\{(\w+)\}/g, (_, name: string) => String(vars?.[name]))

describe('parameterLabel', () => {
  it('names the weak parameter without its place', () => {
    expect(parameterLabel(t, 'query:b')).toBe('Parameter b')
  })

  it('keeps a colon that belongs to the name', () => {
    expect(parameterLabel(t, 'body:user:name')).toBe('Parameter user:name')
    expect(parameterLabel(t, 'b')).toBe('Parameter b')
  })

  it('says nothing when there is none', () => {
    expect(parameterLabel(t, '')).toBe('')
    expect(parameterLabel(t, undefined)).toBe('')
    expect(parameterLabel(t, 'query:')).toBe('')
  })

  it('shows a name from a scanned site as harmless text of limited length', () => {
    const label = parameterLabel(t, `query:a\u202Eb\n${'x'.repeat(500)}`)
    expect(label).not.toMatch(/[\u202E\n]/)
    expect(label.length).toBeLessThan(100)
  })
})
