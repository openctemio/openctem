import { describe, expect, it } from 'vitest'
import {
  currentRefusal,
  groupRefusals,
  refusalStanding,
  splitByAge,
  splitRefusals,
} from '../refusal-groups'
import type { CITokenRefusal } from '../../types'

const refusal = (over: Partial<CITokenRefusal>): CITokenRefusal =>
  ({
    id: 'r',
    at: '2026-11-20T10:00:00Z',
    provider: 'gitlab',
    repository: 'group/app',
    ref: 'refs/heads/feature',
    event: 'push',
    reasons: ['ref_not_allowed'],
    configs: [],
    ...over,
  }) as CITokenRefusal

describe('groupRefusals', () => {
  it('folds identical refusals into one group with the count and the newest time', () => {
    const groups = groupRefusals([
      refusal({ id: 'a', at: '2026-11-20T10:00:00Z' }),
      refusal({ id: 'b', at: '2026-11-22T10:00:00Z' }),
      refusal({ id: 'c', at: '2026-11-21T10:00:00Z' }),
    ])
    expect(groups).toHaveLength(1)
    expect(groups[0].count).toBe(3)
    expect(groups[0].lastAt).toBe('2026-11-22T10:00:00Z')
    expect(groups[0].refusal.id).toBe('b')
  })

  it('keeps refusals of another ref, repository, event or rule apart', () => {
    const groups = groupRefusals([
      refusal({ id: 'a' }),
      refusal({ id: 'b', ref: 'refs/heads/main' }),
      refusal({ id: 'c', repository: 'group/other' }),
      refusal({ id: 'd', event: 'merge_request' }),
      refusal({ id: 'e', reasons: ['repository_not_allowed'] }),
    ])
    expect(groups).toHaveLength(5)
    expect(groups.every((g) => g.count === 1)).toBe(true)
  })

  it('treats the same rules in another order as one group', () => {
    const groups = groupRefusals([
      refusal({ id: 'a', reasons: ['ref_not_allowed', 'ref_not_protected'] }),
      refusal({ id: 'b', reasons: ['ref_not_protected', 'ref_not_allowed'] }),
    ])
    expect(groups).toHaveLength(1)
    expect(groups[0].count).toBe(2)
  })

  it('keeps workflow refusals naming different pipeline files apart', () => {
    const groups = groupRefusals([
      refusal({
        id: 'a',
        reasons: ['workflow_not_allowed'],
        message: 'pipeline definition "a.yml" is not listed',
      }),
      refusal({
        id: 'b',
        reasons: ['workflow_not_allowed'],
        message: 'pipeline definition "b.yml" is not listed',
      }),
    ])
    expect(groups).toHaveLength(2)
  })

  it('orders groups newest first', () => {
    const groups = groupRefusals([
      refusal({ id: 'old', ref: 'refs/heads/old', at: '2026-11-01T00:00:00Z' }),
      refusal({ id: 'new', ref: 'refs/heads/new', at: '2026-11-25T00:00:00Z' }),
    ])
    expect(groups.map((g) => g.refusal.id)).toEqual(['new', 'old'])
  })
})

describe('refusals judged again by the current rules', () => {
  const allowed = (over: Partial<CITokenRefusal> = {}) =>
    refusal({
      now: { state: 'admitted', rule: 'refs', value: 'feature/*', config_id: 'c1' },
      ...over,
    } as Partial<CITokenRefusal>)

  it('splits the jobs the current rules admit from those still refused', () => {
    const { refused, allowed: ok } = splitRefusals([
      allowed({ id: 'a' }),
      refusal({ id: 'b' }),
      refusal({ id: 'c', now: { state: 'unknown' } } as Partial<CITokenRefusal>),
      refusal({
        id: 'd',
        now: { state: 'refused', reasons: ['event_not_allowed'] },
      } as Partial<CITokenRefusal>),
    ])
    expect(ok.map((r) => r.id)).toEqual(['a'])
    // No judgement at all stays refused; an old record the rules cannot
    // judge again is apart.
    expect(refused.map((r) => r.id)).toEqual(['b', 'd'])
  })

  it('keeps apart what cannot be judged again, and moves causes applied since to allowed', () => {
    const old = refusal({
      id: 'old',
      ref: 'refs/heads/feature/T-1-x',
      now: { state: 'unknown' },
    } as Partial<CITokenRefusal>)
    const replay = refusal({
      id: 'replay',
      reasons: ['replay'],
      now: { state: 'unknown' },
    } as Partial<CITokenRefusal>)
    // Without the rules: the old record cannot be judged; a replay is not a rule and stays refused.
    let split = splitRefusals([old, replay])
    expect(split.unknown.map((r) => r.id)).toEqual(['old'])
    expect(split.refused.map((r) => r.id)).toEqual(['replay'])
    // With rules that already admit its branch: allowed, never a fix again.
    split = splitRefusals([old, replay], { refs: ['feature/*', 'feature/**', 'develop'] })
    expect(split.allowed.map((r) => r.id)).toEqual(['old'])
    expect(refusalStanding(old, { refs: ['feature/*'] })).toBe('appliedSince')
    expect(refusalStanding(old, { refs: ['develop'] })).toBe('unknown')
    // The server's judgement wins over the client mirror.
    const refusedNow = refusal({
      now: { state: 'refused', reasons: ['ref_not_allowed'] },
    } as Partial<CITokenRefusal>)
    expect(refusalStanding(refusedNow, { refs: [] })).toBe('refused')
  })

  it('splits groups by the age of their last job', () => {
    const now = Date.parse('2026-12-04T00:00:00Z')
    const groups = groupRefusals([
      refusal({ id: 'new', ref: 'refs/heads/a', at: '2026-12-01T00:00:00Z' }),
      refusal({ id: 'old', ref: 'refs/heads/b', at: '2026-11-20T00:00:00Z' }),
    ])
    const { recent, older } = splitByAge(groups, now, 7)
    expect(recent.map((g) => g.refusal.id)).toEqual(['new'])
    expect(older.map((g) => g.refusal.id)).toEqual(['old'])
  })

  it('shows the cause the current rules refuse for', () => {
    const r = refusal({
      now: { state: 'refused', reasons: ['event_not_allowed'] },
    } as Partial<CITokenRefusal>)
    expect(currentRefusal(r).reasons).toEqual(['event_not_allowed'])
    const unknown = refusal({ now: { state: 'unknown' } } as Partial<CITokenRefusal>)
    expect(currentRefusal(unknown).reasons).toEqual(['ref_not_allowed'])
  })

  it('groups the same job with its first and last time, apart from an allowed one', () => {
    const groups = groupRefusals([
      refusal({ id: 'a', at: '2026-11-19T10:00:00Z' }),
      refusal({ id: 'b', at: '2026-11-21T10:00:00Z' }),
      refusal({ id: 'c', at: '2026-11-20T10:00:00Z' }),
      allowed({ id: 'd' }),
    ])
    expect(groups).toHaveLength(2)
    const still = groups.find((g) => g.refusal.id === 'b')
    expect(still?.count).toBe(3)
    expect(still?.firstAt).toBe('2026-11-19T10:00:00Z')
    expect(still?.lastAt).toBe('2026-11-21T10:00:00Z')
  })
})
