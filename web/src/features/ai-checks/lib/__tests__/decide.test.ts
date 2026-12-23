import { describe, expect, it } from 'vitest'

import type { CheckGroup } from '../../types'
import { decisionBlock, runnableKinds } from '../decide'

const group = (over: Partial<CheckGroup> = {}): CheckGroup => ({
  key: 'g1',
  tool: 'semgrep',
  check_name: 'SQL query built from a string',
  verdict: 'likely_false_positive',
  parameter: '',
  findings: 40,
  answers: 4,
  severities: { medium: 40 },
  kev: 0,
  missing: [],
  viewer: null,
  decided: null,
  other_answers: {},
  reasons: [],
  per_reason: false,
  sample: ['a', 'b', 'c'],
  opened: ['a', 'b', 'c'],
  ...over,
})

describe('decisionBlock', () => {
  it('lets a person decide after the whole sample', () => {
    expect(decisionBlock(group(), 'prepare')).toBeNull()
  })

  it('counts only opened findings that are in the sample', () => {
    expect(decisionBlock(group({ opened: ['a', 'x', 'y', 'z'] }), 'prepare')).toEqual({
      kind: 'open_sample',
      left: 2,
    })
  })

  it('asks for a decision per reason when the server says so', () => {
    expect(decisionBlock(group({ per_reason: true }), 'prepare')).toEqual({ kind: 'per_reason' })
    expect(decisionBlock(group({ per_reason: true }), 'prepare', 'r1')).toBeNull()
  })

  it('a decided group and a check that only advises take no decision', () => {
    const decided = { by: 'Lan', at: '2026-12-24T02:00:00Z', counts: {} }
    expect(decisionBlock(group({ decided }), 'prepare')).toEqual({ kind: 'decided' })
    expect(decisionBlock(group(), 'advise')).toEqual({ kind: 'advise_only' })
  })

  it('cannot tell is never decided as a group', () => {
    expect(decisionBlock(group({ verdict: 'cannot_tell' }), 'prepare')).toEqual({
      kind: 'cannot_tell',
    })
  })

  it('an empty sample is not "seen"', () => {
    expect(decisionBlock(group({ sample: [], opened: [] }), 'prepare')).toEqual({
      kind: 'open_sample',
      left: 1,
    })
  })
})

describe('runnableKinds', () => {
  const kind = (k: string, says: 'good' | 'bad' | 'too_little', left: number) => ({
    kind: k,
    judged: 10,
    agree: 10,
    false_positives: 4,
    but_real: 0,
    left,
    says,
  })

  it('takes the good ones; one with too little only when the person chose it; a bad one never', () => {
    const kinds = [
      kind('dast', 'good', 5120),
      kind('va', 'bad', 4764),
      kind('iac', 'too_little', 20),
    ]
    expect(runnableKinds(kinds, [])).toEqual({ kinds: ['dast'], findings: 5120 })
    expect(runnableKinds(kinds, ['iac', 'va'])).toEqual({ kinds: ['dast', 'iac'], findings: 5140 })
  })

  it('leaves out a kind with nothing left', () => {
    expect(runnableKinds([kind('dast', 'good', 0)], [])).toEqual({ kinds: [], findings: 0 })
  })
})
