import { describe, expect, it } from 'vitest'
import { routeRefusal } from '../route-refusal'
import { firstRefusal, OPEN_GATE, refuse } from '@/features/shared/lib/action-gate'

const t = (key: string, fallback?: string, vars?: Record<string, string | number>) =>
  (fallback ?? key).replace(/\{(\w+)\}/g, (_, k) => String(vars?.[k] ?? `{${k}}`))

describe('routeRefusal', () => {
  const gate = { permissions: ['findings:exposures:triage', 'findings:write'] }

  it('is null when the caller passes the route gate', () => {
    expect(routeRefusal(gate, ['findings:write', 'findings:exposures:triage'], 'member', t)).toBe(
      null
    )
  })

  it('names only the permissions the caller lacks', () => {
    const why = routeRefusal(gate, ['findings:write'], 'viewer', t) ?? ''
    expect(why).toMatch(/You need the permission/)
    expect(why).toMatch(/exposure|triage/i)
    expect(why).not.toMatch(/findings:write\b.*findings:write/)
  })

  it('names a role gate and an any-of gate', () => {
    expect(routeRefusal({ min_role: 'admin' }, [], 'member', t)).toMatch(/owner or administrator/)
    expect(routeRefusal({ any_of: [['a:b', 'c:d']] }, [], 'member', t)).toMatch(/one of these/)
  })
})

describe('firstRefusal', () => {
  it('is open when no gate refuses, and the first refusal otherwise', () => {
    expect(firstRefusal(null, undefined, OPEN_GATE)).toBe(OPEN_GATE)
    const a = refuse('first')
    expect(firstRefusal(OPEN_GATE, a, refuse('second'))).toBe(a)
  })
})
