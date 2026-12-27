import { describe, expect, it } from 'vitest'

import { groupView, item } from '../../__tests__/fixtures'
import type { GroupView } from '../../types'
import { decisionBlock, runnableKinds } from '../decide'

const three = [
  item('a', { opened: true }),
  item('b', { opened: true }),
  item('c', { opened: true }),
]
const group = (over: Partial<GroupView> = {}) => groupView({ sample: three, ...over })

describe('decisionBlock', () => {
  it('lets a person decide after the whole sample', () => {
    expect(decisionBlock(group(), 'prepare')).toBeNull()
  })

  it('counts only opened findings that are in the sample', () => {
    const g = group({
      sample: [item('a', { opened: true }), item('b'), item('c')],
      items: [item('x', { opened: true }), item('y', { opened: true })],
    })
    expect(decisionBlock(g, 'prepare')).toEqual({ kind: 'open_sample', left: 2 })
  })

  it('counts what was opened on this page before the group is read again', () => {
    const g = group({ sample: [item('a'), item('b')] })
    expect(decisionBlock(g, 'prepare', { openedHere: new Set(['a']) })).toEqual({
      kind: 'open_sample',
      left: 1,
    })
    expect(decisionBlock(g, 'prepare', { openedHere: new Set(['a', 'b']) })).toBeNull()
  })

  it('asks for a decision per reason when the server says so', () => {
    expect(decisionBlock(group({ per_reason: true }), 'prepare')).toEqual({ kind: 'per_reason' })
    expect(decisionBlock(group({ per_reason: true }), 'prepare', { reason: 'r1' })).toBeNull()
  })

  it('a decided group and a check that only advises take no decision', () => {
    expect(decisionBlock(group({ waiting: 0 }), 'prepare')).toEqual({ kind: 'decided' })
    expect(decisionBlock(group(), 'advise')).toEqual({ kind: 'advise_only' })
  })

  it('cannot tell is never decided as a group', () => {
    expect(decisionBlock(group({ verdict: 'cannot_tell' }), 'prepare')).toEqual({
      kind: 'cannot_tell',
    })
  })

  it('an empty sample is not "seen"', () => {
    expect(decisionBlock(group({ sample: [] }), 'prepare')).toEqual({
      kind: 'open_sample',
      left: 1,
    })
  })
})

describe('runnableKinds', () => {
  const kind = (k: string, says: 'good' | 'bad' | 'too_little' | 'none_false', left: number) => ({
    kind: k,
    judged: 10,
    compared: 10,
    cannot_tell: 0,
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
      kind('cloud', 'none_false', 7),
    ]
    expect(runnableKinds(kinds, [])).toEqual({ kinds: ['dast'], findings: 5120 })
    expect(runnableKinds(kinds, ['iac', 'va'])).toEqual({ kinds: ['dast', 'iac'], findings: 5140 })
    expect(runnableKinds(kinds, ['cloud'])).toEqual({ kinds: ['dast', 'cloud'], findings: 5127 })
  })

  it('leaves out a kind with nothing left', () => {
    expect(runnableKinds([kind('dast', 'good', 0)], [])).toEqual({ kinds: [], findings: 0 })
  })
})
