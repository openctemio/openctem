/**
 * The figures above the control tests. Every control that is not passed or
 * failed counts as untested (a control with any other status too), so the
 * three buckets always add up to the total.
 */
export function summarizeControlTests(tests: readonly { status?: string }[]): {
  total: number
  passed: number
  failed: number
  untested: number
  coveragePct: number | null
} {
  const total = tests.length
  const passed = tests.filter((t) => t.status === 'pass').length
  const failed = tests.filter((t) => t.status === 'fail').length
  const untested = total - passed - failed
  const tested = passed + failed
  // Nothing tested yet: there is no coverage figure to show, not 0%.
  const coveragePct = tested > 0 ? Math.round((tested / total) * 100) : null
  return { total, passed, failed, untested, coveragePct }
}
