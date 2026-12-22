/**
 * The list header stability gate on Vulnerabilities, the CVE catalog and Emerging
 * threats (the rules and their steps: e2e/helpers/list-toolbar-stability.ts; the
 * attack surface: 35b; Sensors, scans and Credential leaks: 35c; Findings: 62;
 * Assets and Scans: 62b).
 */
import { test } from '../fixtures/authenticated-page'
import {
  headerHoldsStill,
  pagingHoldsStill,
  saysItsCountOnce,
} from '../helpers/list-toolbar-stability'

test.describe('Vulnerabilities list header', { tag: ['@vulnerabilities'] }, () => {
  headerHoldsStill('/vulnerabilities')
  pagingHoldsStill('/vulnerabilities')
  saysItsCountOnce('/vulnerabilities')
})
test.describe('CVE catalog list header', { tag: ['@vulnerabilities'] }, () => {
  headerHoldsStill('/exposures/vulnerabilities?tab=catalog')
  saysItsCountOnce('/exposures/vulnerabilities?tab=catalog')
})
test.describe('Emerging threats list header', { tag: ['@prioritization'] }, () => {
  headerHoldsStill('/emerging-threats')
  pagingHoldsStill('/emerging-threats')
  saysItsCountOnce('/emerging-threats')
})
