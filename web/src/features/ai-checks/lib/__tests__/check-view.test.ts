import { describe, expect, it } from 'vitest'

import type { AICheck, CheckAction, HeldReason } from '../../types'
import { checkNotice, checkScreen, pollEvery } from '../check-view'

function check(over: Partial<AICheck> = {}): AICheck {
  return {
    id: 'c1',
    state: 'running',
    started_by: { id: 'u1', name: 'An' },
    connection: 'Internal model',
    data_sent: [],
    level: 'prepare',
    hours: null,
    limit_tokens: 8_300_000,
    used_tokens: 0,
    position: null,
    held: null,
    slow: null,
    now: [],
    counts: { total: 0, questions: 0, answered: 0, failed: 0, waiting: 0, left_out: 0 },
    left_out: [],
    progress: {
      done: 0,
      for_people: { real: 0, likely_false_positive: 0 },
      stuck: { information_missing: 0, no_answer: 0 },
    },
    estimate: null,
    budget: { limit: 0, used: 0, left: 0 },
    trial: { size: 50, judged: 0 },
    ends_about: null,
    actions: [],
    ...over,
  }
}
const held = (reason: HeldReason, actions: CheckAction[] = []) =>
  check({ held: { reason, since: '2026-12-24T02:03:00Z', last_try: null }, actions })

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
    expect(checkScreen(check({ state: 'stopped', trial: { size: 50, judged: 3 } }))).toBe('report')
  })
})

describe('checkNotice', () => {
  it('is empty while the work goes on', () => {
    expect(checkNotice(check())).toBeNull()
  })

  it('a wait that ends by itself offers nothing to press', () => {
    // The month's budget comes back by itself: no action, whatever the server allows.
    expect(checkNotice(held('budget', ['continue', 'stop']))).toMatchObject({
      reason: 'budget',
      waits: true,
      action: null,
    })
  })

  it.each([
    ['provider', 'open_connection'],
    ['answers_fail', 'open_connection'],
    ['limit', 'raise_limit'],
    ['connection_changed', 'new_trial'],
    ['person', 'continue'],
  ] as const)('%s leads to %s', (reason, action) => {
    const n = checkNotice(held(reason, ['continue', 'change']))
    expect(n).toMatchObject({ reason, waits: false, action })
  })

  it('offers only what the server allows this reader', () => {
    expect(checkNotice(held('limit', []))?.action).toBeNull()
    expect(checkNotice(held('person', []))?.action).toBeNull()
    expect(checkNotice(held('connection_changed', []))?.action).toBeNull()
    expect(checkNotice(held('no_access', ['continue']))?.action).toBeNull()
    expect(checkNotice(held('no_access', ['takeover']))?.action).toBe('takeover')
  })

  it('a reason this version does not know still says that the work stands still', () => {
    expect(checkNotice(held('something_new' as HeldReason, ['continue']))).toMatchObject({
      reason: 'unknown',
      waits: false,
      action: 'continue',
    })
  })

  it('slow is not a stop, and leads to the finished work', () => {
    const n = checkNotice(check({ slow: { reason: 'too_many_waiting', since: '2026-12-24T02:03:00Z' } }))
    expect(n).toMatchObject({ reason: 'too_many_waiting', waits: true, action: 'review' })
  })

  it('a stop is said before slow', () => {
    const c = held('provider', ['continue'])
    c.slow = { reason: 'too_many_waiting', since: '2026-12-24T02:03:00Z' }
    expect(checkNotice(c)?.reason).toBe('provider')
  })

  it('a finished check has no notice, even with an old reason left on it', () => {
    expect(checkNotice({ ...held('provider', ['continue']), state: 'done' })).toBeNull()
    expect(checkNotice({ ...held('provider', ['continue']), state: 'stopped' })).toBeNull()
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
