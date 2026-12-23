/**
 * The list header stability gate on Findings (the rules and their steps:
 * e2e/helpers/list-toolbar-stability.ts). Assets and Scans are in 62b and the other
 * lists in 35, 35b and 35c, so they run in different CI shards.
 */
import { test } from '../fixtures/authenticated-page'
import {
  benchmarksNeverMoveTheHeader,
  changedViewSaysSo,
  headerHoldsStill,
  oneOverflowMenu,
  pagingHoldsStill,
  quickViewPinNeverCoversTheCount,
  saysItsCountOnce,
} from '../helpers/list-toolbar-stability'

test.describe('Findings list header', { tag: ['@findings'] }, () => {
  headerHoldsStill('/findings')
  pagingHoldsStill('/findings')
  saysItsCountOnce('/findings')
  changedViewSaysSo()
  quickViewPinNeverCoversTheCount()
  oneOverflowMenu()
  benchmarksNeverMoveTheHeader()
})
