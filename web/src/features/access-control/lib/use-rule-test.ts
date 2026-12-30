'use client'

import { useCallback, useState } from 'react'
import { toast } from 'sonner'

import { useTranslation } from '@/context/i18n-provider'
import { fetcherWithOptions } from '@/lib/api/client'
import { getErrorMessage } from '@/lib/api/error-handler'
import { formatNumber } from '@/lib/app-locale'

import type { TestRuleResult } from '../types/assignment-rule.types'

/**
 * Tries a rule on the findings the person may see and says how many match out
 * of how many were looked at. A failed test is an error with Retry, never "no
 * match". One test runs at a time.
 */
export function useRuleTest() {
  const { t } = useTranslation()
  const [isTesting, setIsTesting] = useState(false)

  const testRule = useCallback(
    async function test(ruleId: string) {
      setIsTesting(true)
      try {
        const res = await fetcherWithOptions<TestRuleResult>(
          `/api/v1/assignment-rules/${ruleId}/test`,
          { method: 'POST' }
        )
        const numbers = {
          matched: formatNumber(res.matching_findings),
          examined: formatNumber(res.examined),
        }
        if (!res.complete) {
          toast.info(
            t(
              'org.assignmentRules.testPartial',
              'Matches at least {matched} of the {examined} newest findings',
              numbers
            )
          )
        } else if (res.total === 0) {
          toast.info(t('org.assignmentRules.testNoFindings', 'There are no findings to test on'))
        } else {
          toast.success(
            t(
              'org.assignmentRules.testMatched',
              'Matches {matched} of {examined} findings',
              numbers
            )
          )
        }
      } catch (error) {
        toast.error(
          getErrorMessage(error, t('org.assignmentRules.testFailed', 'Could not test rule')),
          {
            action: { label: t('common.retry', 'Retry'), onClick: () => void test(ruleId) },
          }
        )
      } finally {
        setIsTesting(false)
      }
    },
    [t]
  )

  return { testRule, isTesting }
}
