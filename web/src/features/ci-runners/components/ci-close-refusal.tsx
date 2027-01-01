'use client'

import { Info } from 'lucide-react'

import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { useTranslation } from '@/context/i18n-provider'

import { CLOSE_REFUSAL_CODES, type CloseRefusalCode } from '../lib/ci'

// English fallbacks of scans.ci.closeRefusal.<code> and <code>Fix.
const WHY: Record<CloseRefusalCode, string> = {
  not_verified: 'The run did not sign in with a trusted CI token.',
  not_a_push: 'Only a push to a branch closes findings.',
  no_pipeline: 'The run is not linked to a pipeline.',
  branch_not_counting: 'This branch is neither the default branch nor protected.',
  scan_failures: 'A scan failed in this run.',
  uploads_not_applied: 'Some results were not stored.',
  findings_over_cap: 'The run sent more findings than one run can hold.',
  no_reports: 'The run sent no scan results.',
  coverage_gap: 'A report did not cover the whole repository.',
  lookup_failed: 'The platform could not check this run.',
  no_one_default_branch: 'The repository does not have exactly one default branch.',
}
const FIX: Record<CloseRefusalCode, string> = {
  not_verified: 'Sign the job in with OIDC.',
  not_a_push: 'Scan the branch after merging.',
  no_pipeline: 'Run the pipeline again.',
  branch_not_counting: 'Scan the default branch.',
  scan_failures: 'Fix the scan, then run it again.',
  uploads_not_applied: 'Run the job again.',
  findings_over_cap: 'Split the scan into smaller runs.',
  no_reports: 'Check that the scan step uploads its report.',
  coverage_gap: 'Run a full scan.',
  lookup_failed: 'Run the job again.',
  no_one_default_branch: 'Set one default branch on the repository.',
}

/** Why a judged run closed no finding, and what to do; nothing for no reason. */
export function CICloseRefusal({ reason }: { reason?: string }) {
  const { t } = useTranslation()
  const code = CLOSE_REFUSAL_CODES.find((c) => c === reason)
  if (!code) return null
  return (
    <Alert data-testid="ci-run-close-refusal">
      <Info className="size-4" aria-hidden />
      <AlertTitle className="line-clamp-none">
        {t('scans.ci.closeRefusal.title', 'This run closed no findings')}
      </AlertTitle>
      <AlertDescription>
        <p>{t(`scans.ci.closeRefusal.${code}`, WHY[code])}</p>
        <p>{t(`scans.ci.closeRefusal.${code}Fix`, FIX[code])}</p>
      </AlertDescription>
    </Alert>
  )
}
