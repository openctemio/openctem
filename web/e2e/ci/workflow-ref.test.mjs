// node --test web/e2e/ci
//
// The nightly run takes the workflow file from the default branch and tests
// develop. A job that checks out without saying so gets the default branch: the
// images were built from the last release while the specs came from develop.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

const workflow = readFileSync(
  new URL('../../../.github/workflows/web-e2e.yml', import.meta.url),
  'utf8'
)
const onSchedule = "ref: ${{ github.event_name == 'schedule' && 'develop' || '' }}"

test('every checkout of the nightly run takes develop', () => {
  const steps = workflow.split(/^ {6}- /m).filter((s) => s.startsWith('uses: actions/checkout@'))
  assert.ok(steps.length >= 5, `found ${steps.length} checkout steps`)
  const without = steps.filter((s) => !s.includes(onSchedule)).length
  assert.equal(without, 0, `${without} of ${steps.length} checkout steps take the default branch`)
})
