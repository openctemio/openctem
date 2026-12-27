import { expect, test } from '@playwright/test'

/**
 * Data the CI seed (`e2e/ci/seed.sh`) always creates. In CI its absence is a
 * fault of the run or of the test, so the test fails; a local run against an
 * organization without it skips.
 */
export function needsSeeded(present: boolean, what: string) {
  if (process.env.CI) expect(present, `the CI seed creates ${what}`).toBe(true)
  test.skip(!present, `needs ${what}`)
}
