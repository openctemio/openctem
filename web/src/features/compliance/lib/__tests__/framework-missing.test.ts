import { describe, it, expect } from 'vitest'
import { frameworkMissing } from '../framework-missing'

describe('frameworkMissing', () => {
  it('counts controls nobody assessed, as the Controls tab lists them', () => {
    // CIS Controls: 18 controls, none assessed yet: all 18 are missing.
    expect(frameworkMissing({ total: 18, implemented: 0, partial: 0, notApplicable: 0 })).toBe(18)
    // One implemented: 17 left, not 0.
    expect(frameworkMissing({ total: 18, implemented: 1, partial: 0, notApplicable: 0 })).toBe(17)
    expect(frameworkMissing({ total: 18, implemented: 5, partial: 3, notApplicable: 2 })).toBe(8)
  })
  it('is never negative', () => {
    expect(frameworkMissing({ total: 3, implemented: 4, partial: 0, notApplicable: 0 })).toBe(0)
  })
})
