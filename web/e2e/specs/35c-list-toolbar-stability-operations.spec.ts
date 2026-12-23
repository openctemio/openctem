/**
 * The list header stability gate on Sensors, Scan runs, Credential leaks and Scan
 * workflows, and the first load of the lists without a toolbar spec of their own
 * (the rules and their steps: e2e/helpers/list-toolbar-stability.ts).
 */
import { test } from '../fixtures/authenticated-page'
import {
  firstLoadHoldsStill,
  headerHoldsStill,
  saysItsCountOnce,
} from '../helpers/list-toolbar-stability'

test.describe('Sensors list header', { tag: ['@sensors'] }, () => {
  headerHoldsStill('/sensors')
  saysItsCountOnce('/sensors')
})
test.describe('Scan runs list header', { tag: ['@scans'] }, () => {
  headerHoldsStill('/scans/runs')
  saysItsCountOnce('/scans/runs')
})
test.describe('Credential leaks list header', { tag: ['@credentials'] }, () => {
  headerHoldsStill('/credentials')
  saysItsCountOnce('/credentials')
})
test.describe('Scan workflows list header', { tag: ['@scans'] }, () => {
  headerHoldsStill('/scans/workflows')
  saysItsCountOnce('/scans/workflows')
})
// The other lists with a title row: the first load only (nothing drawn moves
// when the data arrive), the rest of the sequence needs a toolbar spec of its own.
test.describe('Finding list headers on first load', { tag: ['@findings'] }, () => {
  for (const route of ['/findings/approvals', '/findings/ready-to-close', '/exposures'])
    firstLoadHoldsStill(route, { optional: true })
})
test.describe('Inventory list headers on first load', { tag: ['@assets'] }, () => {
  for (const route of ['/assets/changes', '/assets/groups', '/components'])
    firstLoadHoldsStill(route, { optional: true })
})
test.describe('Scan approvals header on first load', { tag: ['@scans'] }, () => {
  firstLoadHoldsStill('/scans/approvals', { optional: true })
})
test.describe('Audit log header on first load', { tag: ['@settings'] }, () => {
  firstLoadHoldsStill('/settings/audit-log', { optional: true })
})
