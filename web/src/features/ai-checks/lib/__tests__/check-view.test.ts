import { describe, expect, it } from 'vitest'

import { aiCheck } from '../../__tests__/fixtures'
import type { CheckAction, HeldReason, NoFalsePositive } from '../../types'
import { checkNotice, checkScreen, noFalsePositive, pollEvery } from '../check-view'

const check = aiCheck
const held = (reason: HeldReason, actions: CheckAction[] = []) =>
  check({ held: reason, held_since: '2026-12-24T02:03:00Z', actions })

describe('checkScreen', () => {
  it.each([
    ['preparing', 'preparing'],
    ['ready', 'assign'],
    ['in_line', 'in_line'],
    ['trial', 'working'],
    ['review', 'trial'],
    ['running', 'working'],
    ['done', 'report'],
    ['stopped', 'report'],
  ] as const)('%s shows %s', (state, screen) => {
    expect(checkScreen(check({ state }))).toBe(screen)
  })

  it('shows the review of the first 500 while the check stands still for it', () => {
    expect(checkScreen(held('first_500'))).toBe('first_500')
  })

  it('a check stopped during the trial keeps its report, not the blind trial', () => {
    expect(checkScreen(check({ state: 'stopped', trial_left: 47 }))).toBe('report')
  })
})

describe('checkNotice', () => {
  it('is empty while the work goes on', () => {
    expect(checkNotice(check())).toBeNull()
  })

  it.each([
    ['budget', null],
    ['model_away', null],
    // It goes on by itself, but only once the provider takes the requests again.
    ['provider', 'open_connection'],
  ] as const)('%s goes on by itself; the lead is %s', (reason, action) => {
    // Whatever the server allows.
    expect(checkNotice(held(reason, ['suspend', 'reactivate', 'cancel']))).toMatchObject({
      reason,
      waits: true,
      action,
    })
  })

  it('says when the model is asked next, only for the two that ask again', () => {
    const at = '2026-12-24T02:30:00Z'
    const next = (reason: HeldReason, over = {}) =>
      checkNotice({ ...held(reason), tries_again_at: at, ...over })?.next
    expect(next('provider')).toBe(at)
    expect(next('model_away')).toBe(at)
    expect(next('person')).toBeNull()
    expect(next('provider', { tries_again_at: undefined })).toBeNull()
  })

  it.each([
    ['answers_fail', 'open_connection'],
    ['limit', 'raise_limit'],
    ['connection_changed', 'new_trial'],
    ['person', 'continue'],
  ] as const)('%s leads to %s', (reason, action) => {
    const n = checkNotice(held(reason, ['reactivate', 'change']))
    expect(n).toMatchObject({ reason, waits: false, action })
  })

  it('offers only what the server allows this reader', () => {
    expect(checkNotice(held('limit', []))?.action).toBeNull()
    expect(checkNotice(held('person'))?.action).toBeNull()
    expect(checkNotice(held('connection_changed', []))?.action).toBeNull()
    expect(checkNotice(held('no_access', ['reactivate']))?.action).toBeNull()
    expect(checkNotice(held('no_access', ['claim']))?.action).toBe('takeover')
  })

  it('nobody has opened it: its person continues, an administrator takes it over', () => {
    expect(checkNotice(held('not_opened', ['reactivate']))).toMatchObject({
      reason: 'not_opened',
      waits: false,
      action: 'continue',
    })
    expect(checkNotice(held('not_opened', ['claim']))?.action).toBe('takeover')
    expect(checkNotice(held('not_opened'))?.action).toBeNull()
  })

  it('offers nothing when the server sends no list of actions', () => {
    expect(checkNotice(check({ held: 'person' }))?.action).toBeNull()
  })

  it('a reason this version does not know still says that the work stands still', () => {
    expect(checkNotice(held('something_new' as HeldReason, ['reactivate']))).toMatchObject({
      reason: 'unknown',
      waits: false,
      action: 'continue',
    })
  })

  it('slow is not a stop, and leads to the finished work', () => {
    const n = checkNotice(check({ slow: true }))
    expect(n).toMatchObject({ reason: 'too_many_waiting', waits: true, action: 'review' })
  })

  it('a stop is said before slow', () => {
    const c = held('provider', ['reactivate'])
    c.slow = true
    expect(checkNotice(c)?.reason).toBe('provider')
  })

  it('a finished check has no notice, even with an old reason left on it', () => {
    expect(checkNotice({ ...held('provider', ['reactivate']), state: 'done' })).toBeNull()
    expect(checkNotice({ ...held('provider', ['reactivate']), state: 'stopped' })).toBeNull()
  })
})

describe('pollEvery', () => {
  it('reads often while something moves, seldom while it stands still, never at the end', () => {
    expect(pollEvery(check({ state: 'preparing' }))).toBe(2_000)
    expect(pollEvery(check())).toBe(5_000)
    expect(pollEvery(held('provider'))).toBe(30_000)
    expect(pollEvery(check({ state: 'in_line' }))).toBe(30_000)
    expect(pollEvery(check({ state: 'done' }))).toBe(0)
    expect(pollEvery(check({ state: 'stopped' }))).toBe(0)
    expect(pollEvery(undefined)).toBe(0)
  })
})

describe('what no trial can show yet', () => {
  const at = (rows: [string, NoFalsePositive['reason'], number][], answered = 0) =>
    noFalsePositive(
      aiCheck({
        counts: { ...aiCheck().counts, total: 100, left_out: 10, answered },
        estimate: {
          ...{ questions: 1, tokens: 1, measured: false, fits: true },
          no_false_positive: rows.map(([kind, reason, findings]) => ({
            ...{ kind, reason, findings, of: findings },
          })),
        },
      })
    )

  it.each([
    ['every finding left, by a setting', [['code', 'data_level', 90]], 0, true],
    ['one finding could still be told', [['code', 'data_level', 89]], 0, false],
    ['every finding, but no setting helps', [['code', 'not_recorded', 90]], 0, false],
    // Hidden values have their answer already: they neither count nor help.
    [
      'the rest is hidden values',
      [
        ['code', 'data_level', 60],
        ['code', 'value_hidden', 30],
      ],
      30,
      true,
    ],
    [
      'hidden values do not fill the gap',
      [
        ['code', 'data_level', 30],
        ['code', 'value_hidden', 30],
      ],
      30,
      false,
    ],
  ] as [string, [string, NoFalsePositive['reason'], number][], number, boolean][])(
    '%s',
    (_, rows, answered, want) => expect(at(rows, answered).blocked).toBe(want)
  )
})
