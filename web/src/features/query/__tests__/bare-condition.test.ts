/**
 * A long-form condition typed without "<entity> where" (UX-370): read as the
 * condition when it is one, reported with its problems when its field is
 * real but a value is not, left a text search otherwise.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { ParseResult } from '../api/query-api'

const parse = vi.hoisted(() => vi.fn())
vi.mock('../api/query-api', () => ({ queryApi: { parse } }))

import { readBareCondition } from '../lib/bare-condition'

const words = (text: string, over: Partial<ParseResult> = {}): ParseResult => ({
  entity: 'findings',
  valid: true,
  form: 'short',
  text,
  query: `findings where text ~ "${text}"`,
  chips: [{ kind: 'text', text }],
  advanced: false,
  problems: [],
  ...over,
})

describe('readBareCondition', () => {
  beforeEach(() => {
    parse.mockReset()
  })

  it('reads "severity in (critical, high)" as the condition', async () => {
    parse.mockResolvedValue({
      ...words(''),
      form: 'long',
      text: 'severity=critical,high',
      query: 'findings where severity in (critical, high)',
      chips: [{ kind: 'condition', field: 'severity', text: 'severity=critical,high' }],
    })
    const typed = 'severity in (critical, high)'
    const res = await readBareCondition('findings', typed, words(typed))
    expect(parse).toHaveBeenCalledWith({ entity: 'findings', text: `findings where ${typed}` })
    expect(res.valid).toBe(true)
    // A short-form result: the caller stores `query`, not the typed text.
    expect(res.form).toBe('short')
    expect(res.query).toBe('findings where severity in (critical, high)')
  })

  it('reports a value that is not one of the field, at its place in the typed text', async () => {
    const prefix = 'findings where '
    parse.mockResolvedValue({
      ...words(''),
      valid: false,
      form: 'long',
      chips: [],
      problems: [
        {
          code: 'unknown_value',
          message: 'unknown value',
          start: prefix.length + 13,
          end: prefix.length + 20,
          line: 1,
          column: prefix.length + 14,
          field: 'severity',
        },
      ],
    })
    const typed = 'severity in (critcal)'
    const res = await readBareCondition('findings', typed, words(typed))
    expect(res.valid).toBe(false)
    expect(res.problems[0]).toMatchObject({ code: 'unknown_value', start: 13, end: 20 })
  })

  it('keeps the text search when the words are not a condition', async () => {
    parse.mockResolvedValue({
      ...words(''),
      valid: false,
      problems: [
        {
          code: 'unknown_field',
          message: 'unknown field',
          start: 15,
          end: 21,
          line: 1,
          column: 16,
        },
      ],
    })
    const typed = 'apache in production'
    const first = words(typed)
    expect(await readBareCondition('findings', typed, first)).toBe(first)
  })

  it('asks nothing more for a text that is not shaped like a condition', async () => {
    for (const [typed, first] of [
      ['log4j exploit', words('log4j exploit')],
      ['severity>=high', words('', { chips: [{ kind: 'condition', text: 'severity>=high' }] })],
      ['findings where severity in (high)', words('', { form: 'long', chips: [] })],
      ['severity in (', words('', { valid: false })],
    ] as const) {
      expect(await readBareCondition('findings', typed, first)).toBe(first)
    }
    expect(parse).not.toHaveBeenCalled()
  })

  it('keeps the first reading when the second request fails', async () => {
    parse.mockRejectedValue(new Error('offline'))
    const typed = 'status not in (new)'
    const first = words(typed)
    expect(await readBareCondition('findings', typed, first)).toBe(first)
  })

  // UX-392: conditions joined with "and"/"or" are offered to the parser whole.
  it('reads conditions joined with "and" as one expression', async () => {
    const query = 'findings where severity in (critical, high) and status = new'
    parse.mockResolvedValue({
      ...words(''),
      form: 'long',
      text: query,
      query,
      chips: [],
      advanced: true,
    })
    const typed = 'severity in (critical, high) and status = new'
    // The first reading searched for the words of the first condition and
    // kept "status = new" as a filter.
    const first = words('severity in critical, high', {
      chips: [
        { kind: 'text', text: 'severity in critical, high' },
        { kind: 'condition', field: 'status', text: 'status=new' },
      ],
    })
    const res = await readBareCondition('findings', typed, first)
    expect(parse).toHaveBeenCalledWith({ entity: 'findings', text: `findings where ${typed}` })
    expect(res.valid).toBe(true)
    expect(res.query).toBe(query)
  })

  it('reads conditions joined with "or" whose first is short-form shaped', async () => {
    const typed = 'status = new or severity = critical'
    const query = `findings where ${typed}`
    parse.mockResolvedValue({ ...words(''), form: 'long', text: query, query, chips: [] })
    const res = await readBareCondition('findings', typed, words(typed))
    expect(parse).toHaveBeenCalledTimes(1)
    expect(res.query).toBe(query)
  })

  it('keeps a text search joined with "and" when the parser does not read a condition', async () => {
    parse.mockResolvedValue({
      ...words(''),
      valid: false,
      problems: [{ code: 'syntax', message: 'x', start: 15, end: 18, line: 1, column: 16 }],
    })
    const typed = 'sql injection and xss'
    const first = words(typed)
    expect(await readBareCondition('findings', typed, first)).toBe(first)
  })

  it('asks nothing more when every part was already read as a condition', async () => {
    const typed = 'severity=high and status=new'
    const first = words('', {
      chips: [
        { kind: 'condition', field: 'severity', text: 'severity=high' },
        { kind: 'condition', field: 'status', text: 'status=new' },
      ],
    })
    expect(await readBareCondition('findings', typed, first)).toBe(first)
    expect(parse).not.toHaveBeenCalled()
  })
})
