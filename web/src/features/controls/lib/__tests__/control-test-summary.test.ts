import { describe, expect, it } from 'vitest'
import { summarizeControlTests } from '../control-test-summary'

describe('summarizeControlTests', () => {
  it('puts a control with any other status in untested, so the buckets add up', () => {
    const s = summarizeControlTests([{ status: 'pass' }, { status: 'fail' }, { status: 'error' }])
    expect(s).toMatchObject({ total: 3, passed: 1, failed: 1, untested: 1, coveragePct: 67 })
    expect(s.passed + s.failed + s.untested).toBe(s.total)
  })

  it('has no coverage figure while nothing is tested', () => {
    expect(summarizeControlTests([{ status: 'untested' }]).coveragePct).toBeNull()
    expect(summarizeControlTests([])).toMatchObject({ total: 0, untested: 0, coveragePct: null })
  })
})
