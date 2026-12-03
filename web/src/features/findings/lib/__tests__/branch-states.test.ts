import { describe, expect, it } from 'vitest'
import type { FindingBranchSighting } from '../../types'
import { backportSummary, branchRows, branchState } from '../branch-states'

const b = (name: string, over: Partial<FindingBranchSighting> = {}): FindingBranchSighting => ({
  name,
  isDefault: false,
  status: 'open',
  firstSeenAt: '2026-10-01T00:00:00Z',
  lastSeenAt: '2026-10-02T00:00:00Z',
  ...over,
})

describe('branchRows', () => {
  it('uses the server state, with the date it refers to', () => {
    const rows = branchRows([
      b('main', { isDefault: true, state: 'fixed', resolvedAt: '2026-10-05T00:00:00Z' }),
      b('release/1', { isProtected: true, state: 'not_scanned' }),
      b('feat', { state: 'open' }),
      b('old', { state: 'fixed' }),
    ])
    expect(rows.map((r) => [r.state, r.since])).toEqual([
      ['fixed', '2026-10-05T00:00:00Z'],
      ['not_scanned', '2026-10-02T00:00:00Z'],
      ['open', ''],
      ['fixed', '2026-10-02T00:00:00Z'],
    ])
  })
  it('falls back to the status when the server sent no state', () => {
    expect(branchState(b('a'))).toBe('open')
    expect(branchState(b('a', { status: 'auto_fixed' }))).toBe('fixed')
    expect(branchState(b('a', { status: 'resolved' }))).toBe('fixed')
  })
})

describe('backportSummary', () => {
  const fixedDefault = b('main', { isDefault: true, isProtected: true, state: 'fixed' })
  it('names the default branch and the protected branches still open', () => {
    expect(
      backportSummary([
        fixedDefault,
        b('release/1.x', { isProtected: true, state: 'open' }),
        b('release/0.x', { isProtected: true, state: 'not_scanned' }),
        b('release/9', { isProtected: true, state: 'fixed' }),
      ])
    ).toEqual({ fixedOn: 'main', stillOn: ['release/1.x', 'release/0.x'] })
  })
  it('is empty when the default branch is still open', () => {
    expect(
      backportSummary([
        b('main', { isDefault: true, state: 'open' }),
        b('release/1.x', { isProtected: true, state: 'open' }),
      ])
    ).toBeNull()
  })
  it('never lists a feature branch', () => {
    expect(backportSummary([fixedDefault, b('feat/x', { state: 'open' })])).toBeNull()
  })
  it('is empty without a default branch', () => {
    expect(backportSummary([b('release/1.x', { isProtected: true })])).toBeNull()
  })
})
