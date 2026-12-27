import { describe, expect, it } from 'vitest'

import { matchRoutePermission } from '../route-permissions'

describe('AI work routes', () => {
  it.each([
    '/ai-work',
    '/ai-work/c1',
    '/ai-work/c1/results',
    '/ai-work/c1/results/ab12',
    '/ai-work/c1/one-by-one',
  ])('%s needs the right to read AI answers, and the module', (path) => {
    expect(matchRoutePermission(path)).toEqual({
      permission: 'ai_triage:read',
      module: 'ai_triage',
    })
  })
})
