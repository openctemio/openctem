import { describe, it, expect } from 'vitest'

import { triagePollInterval } from '../poll-interval'

describe('triagePollInterval', () => {
  it('starts at 2 seconds and stops growing at 10', () => {
    expect([0, 1, 2, 3, 4, 20].map((n) => triagePollInterval(n))).toEqual([
      2000, 3000, 4500, 6750, 10000, 10000,
    ])
  })

  it('asks as rarely as the told time allows, whatever was asked before', () => {
    const steps = [20, 60, 120, 300, 600, 1200, 3600]
    for (const asked of [0, 20]) {
      expect(steps.map((s) => triagePollInterval(asked, s))).toEqual([
        10000, 10000, 20000, 50000, 60000, 60000, 60000,
      ])
    }
  })
})
