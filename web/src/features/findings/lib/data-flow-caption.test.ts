import { describe, expect, it } from 'vitest'
import { sinkTarget, stepCaption, stepToken } from './data-flow-caption'

describe('sinkTarget', () => {
  it('maps CWE ids to what the sink reaches', () => {
    expect(sinkTarget('CWE-89').fallback).toBe('the database query')
    expect(sinkTarget('CWE-78').fallback).toBe('a system command')
    expect(sinkTarget('CWE-79').fallback).toBe('the page output')
    expect(sinkTarget('CWE-22').fallback).toBe('a file path')
    expect(sinkTarget('CWE-918').fallback).toBe('an outgoing request')
    expect(sinkTarget('CWE-502').fallback).toBe('deserialization')
    expect(sinkTarget('CWE-94').fallback).toBe('code evaluation')
    expect(sinkTarget('CWE-95').fallback).toBe('code evaluation')
    expect(sinkTarget('CWE-1234').fallback).toBe('a sensitive call')
    expect(sinkTarget(undefined).fallback).toBe('a sensitive call')
  })
  it('does not confuse CWE-8 with CWE-89', () => {
    expect(sinkTarget('CWE-8').fallback).toBe('a sensitive call')
  })
})

describe('stepToken', () => {
  it('prefers a short one-line snippet, else the label', () => {
    expect(stepToken('  req.query  ', 'x')).toBe('req.query')
    expect(stepToken('a'.repeat(80), 'id')).toBe('id')
    expect(stepToken('a\nb', 'id')).toBe('id')
    expect(stepToken(undefined, undefined)).toBe('')
  })
})

describe('stepCaption', () => {
  it('names the token and, for a sink, the target', () => {
    const c = stepCaption('sink', 'db.query', 'the database query')
    expect(c.key).toBe('findings.dataFlow.caption.sink')
    expect(c.params).toEqual({ token: 'db.query', target: 'the database query' })
    expect(c.fallback).toBe('Sink: {token} reaches {target} here')
  })
  it('has a role caption for source, propagation and sanitizer', () => {
    expect(stepCaption('source', 'req.query', '').fallback).toContain('untrusted input {token}')
    expect(stepCaption('intermediate', 'sql', '').fallback).toContain('flows into {token}')
    expect(stepCaption('sanitizer', 'escape', '').fallback).toContain('{token} cleans')
  })
  it('drops the token from the caption when there is none', () => {
    const c = stepCaption('source', '', '')
    expect(c.key).toBe('findings.dataFlow.caption.sourceBare')
    expect(c.params).toEqual({})
  })
})
