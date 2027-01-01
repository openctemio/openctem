import { describe, expect, it } from 'vitest'

import { matchRoutePermission } from '../route-permissions'

describe('AI work routes', () => {
  it('/ai-work opens for whoever may ask the AI too: it shows their own questions', () => {
    expect(matchRoutePermission('/ai-work')).toEqual({
      permission: 'ai:runs:read',
      orPermissions: ['ai:work:assign'],
      module: 'ai_triage',
    })
  })

  it.each([
    '/ai-work/c1',
    '/ai-work/c1/results',
    '/ai-work/c1/results/ab12',
    '/ai-work/c1/one-by-one',
  ])('%s needs the right to read AI answers, and the module', (path) => {
    expect(matchRoutePermission(path)).toEqual({
      permission: 'ai:runs:read',
      module: 'ai_triage',
    })
  })
})
