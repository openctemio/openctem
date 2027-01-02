import { describe, expect, it } from 'vitest'

import { nextStateFilter } from '../removed-filter'

describe('nextStateFilter', () => {
  it('shows removed sensors alone: choosing Removed drops the other states', () => {
    expect(nextStateFilter(['online'], ['online', 'revoked'])).toEqual(['revoked'])
  })

  it('leaves Removed when another state is chosen', () => {
    expect(nextStateFilter(['revoked'], ['revoked', 'offline'])).toEqual(['offline'])
  })

  it('changes nothing else', () => {
    expect(nextStateFilter(['online'], ['online', 'late'])).toEqual(['online', 'late'])
    expect(nextStateFilter(['revoked'], [])).toEqual([])
  })
})
