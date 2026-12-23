/**
 * The list header stability gate on Assets and Scans (the rules and their steps:
 * e2e/helpers/list-toolbar-stability.ts; Findings: 62-list-toolbar-stability).
 */
import { test } from '../fixtures/authenticated-page'
import {
  headerHoldsStill,
  pagingHoldsStill,
  saysItsCountOnce,
} from '../helpers/list-toolbar-stability'

test.describe('Assets list header', { tag: ['@assets'] }, () => {
  headerHoldsStill('/assets')
  pagingHoldsStill('/assets')
  saysItsCountOnce('/assets')
})
test.describe('Scans list header', { tag: ['@scans'] }, () => {
  headerHoldsStill('/scans')
  pagingHoldsStill('/scans')
  saysItsCountOnce('/scans')
})
