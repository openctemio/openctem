/**
 * The list header stability gate on the attack surface's Exposures, Technologies
 * and Certificates (the rules and their steps: e2e/helpers/list-toolbar-stability.ts;
 * the other lists: 35, 35c, 62 and 62b, one family of routes per file so CI shards
 * can share them).
 */
import { test } from '../fixtures/authenticated-page'
import {
  firstLoadHoldsStill,
  headerHoldsStill,
  pagingHoldsStill,
  saysItsCountOnce,
} from '../helpers/list-toolbar-stability'

test.describe('Attack surface list headers', { tag: ['@attack-surface'] }, () => {
  for (const route of [
    '/attack-surface/exposures',
    '/attack-surface/technologies',
    '/attack-surface/certificates',
  ] as const) {
    headerHoldsStill(route)
    pagingHoldsStill(route)
    saysItsCountOnce(route)
  }
})
// The other lists with a title row: the first load only (nothing drawn moves
// when the data arrive), the rest of the sequence needs a toolbar spec of its own.
test.describe('Attack surface changes header on first load', { tag: ['@attack-surface'] }, () => {
  firstLoadHoldsStill('/attack-surface/changes', { optional: true })
})
