import { describe, expect, it } from 'vitest'
import { checkPath } from '../scope-check-path'
import { scopeCheckHref } from '../scope-check-link'

// English fallbacks with {placeholders} filled, as the provider renders them.
const t = (_key: string, fallback?: string, vars?: Record<string, unknown>) =>
  (fallback ?? '').replace(/\{(\w+)\}/g, (_, k: string) => String(vars?.[k] ?? ''))

const UNDECIDED = 'Not decided: light checks only'

const states = (r: Parameters<typeof checkPath>[0]) =>
  checkPath(r, t, UNDECIDED).steps.map((s) => `${s.key}:${s.state}`)

describe('checkPath', () => {
  it('an allowed target passes every step and names the entry', () => {
    const p = checkPath(
      { allowed: true, via: { kind: 'scope_target', pattern: '*.example.com' } },
      t,
      UNDECIDED
    )
    expect(p.verdict).toBe('tested')
    expect(p.steps.map((s) => s.state)).toEqual(['pass', 'pass', 'pass', 'pass'])
    expect(p.steps.find((s) => s.key === 'in')?.text).toBe('*.example.com')
    expect(p.steps.find((s) => s.key === 'proof')?.text).toBe('Not needed here')
  })

  it('a proved, zone-routed private target shows proof and the zone', () => {
    const p = checkPath(
      {
        allowed: true,
        via: { kind: 'internal', proof: 'verified' },
        zone: { id: 'z', name: 'Office' },
      },
      t,
      UNDECIDED
    )
    expect(p.steps.find((s) => s.key === 'proof')?.text).toBe('Proved')
    expect(p.steps.at(-1)).toMatchObject({ key: 'runs', state: 'pass', text: 'Zone Office' })
  })

  it('a target in neither list is Not decided, never a refusal', () => {
    const p = checkPath({ allowed: false, code: 'no_entry' }, t, UNDECIDED)
    expect(p.verdict).toBe('undecided')
    expect(p.steps.find((s) => s.state === 'stop')).toMatchObject({ key: 'in', text: UNDECIDED })
    expect(states({ allowed: false, code: 'no_entry' })).toEqual([
      'platform:pass',
      'out:pass',
      'in:stop',
      'proof:skip',
    ])
  })

  it('an exclusion stops it at Out of scope and names the rule', () => {
    const p = checkPath(
      { allowed: false, code: 'excluded', rule: { kind: 'exclusion', pattern: 'old.example.com' } },
      t,
      UNDECIDED
    )
    expect(p.verdict).toBe('never')
    expect(p.steps[1]).toMatchObject({ key: 'out', state: 'stop' })
    expect(p.steps[1].text).toContain('old.example.com')
    expect(p.steps.slice(2).every((s) => s.state === 'skip')).toBe(true)
    expect(p.steps.slice(2).map((s) => s.text)).toEqual(['Not checked', 'Not checked'])
  })

  it('a platform rule stops it first', () => {
    const p = checkPath({ allowed: false, code: 'deny_list' }, t, UNDECIDED)
    expect(p.verdict).toBe('never')
    expect(p.steps[0]).toMatchObject({ key: 'platform', state: 'stop' })
  })

  it('a pending entry is Waiting', () => {
    expect(checkPath({ allowed: false, code: 'entry_pending' }, t, UNDECIDED).verdict).toBe(
      'waiting'
    )
  })

  it('proof and zone refusals stop at their own step; Runs on shows only when it stopped', () => {
    expect(states({ allowed: false, code: 'proof_required' })).toEqual([
      'platform:pass',
      'out:pass',
      'in:pass',
      'proof:stop',
    ])
    expect(states({ allowed: false, code: 'zone_none' })).toEqual([
      'platform:pass',
      'out:pass',
      'in:pass',
      'proof:pass',
      'runs:stop',
    ])
  })
})

describe('scopeCheckHref', () => {
  it('encodes the targets into one query value', () => {
    expect(scopeCheckHref(['a.example.com', '192.0.2.0/24'])).toBe(
      '/scope?check=a.example.com%2C192.0.2.0%2F24'
    )
    expect(scopeCheckHref()).toBe('/scope?check=')
  })
})
