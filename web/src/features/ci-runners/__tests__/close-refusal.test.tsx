import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'

import { CICloseRefusal } from '../components/ci-close-refusal'
import { CLOSE_REFUSAL_CODES } from '../lib/ci'

// One sentence and one next step for each reason the API can give.
const SENTENCES: Record<string, [string, string]> = {
  not_verified: ['The run did not sign in with a trusted CI token.', 'Sign the job in with OIDC.'],
  not_a_push: ['Only a push to a branch closes findings.', 'Scan the branch after merging.'],
  no_pipeline: ['The run is not linked to a pipeline.', 'Run the pipeline again.'],
  branch_not_counting: [
    'This branch is neither the default branch nor protected.',
    'Scan the default branch.',
  ],
  scan_failures: ['A scan failed in this run.', 'Fix the scan, then run it again.'],
  uploads_not_applied: ['Some results were not stored.', 'Run the job again.'],
  findings_over_cap: [
    'The run sent more findings than one run can hold.',
    'Split the scan into smaller runs.',
  ],
  no_reports: ['The run sent no scan results.', 'Check that the scan step uploads its report.'],
  coverage_gap: ['A report did not cover the whole repository.', 'Run a full scan.'],
  lookup_failed: ['The platform could not check this run.', 'Run the job again.'],
  no_one_default_branch: [
    'The repository does not have exactly one default branch.',
    'Set one default branch on the repository.',
  ],
}

describe('CICloseRefusal', () => {
  it('has a sentence for every code', () => {
    expect([...CLOSE_REFUSAL_CODES].sort()).toEqual(Object.keys(SENTENCES).sort())
  })

  it.each(Object.entries(SENTENCES))('%s: why and what to do', (code, [why, fix]) => {
    render(<CICloseRefusal reason={code} />)
    const alert = screen.getByTestId('ci-run-close-refusal')
    expect(alert).toHaveTextContent('This run closed no findings')
    expect(alert).toHaveTextContent(why)
    expect(alert).toHaveTextContent(fix)
  })

  it.each([undefined, '', 'something_new'])('shows nothing for %s', (code) => {
    const { container } = render(<CICloseRefusal reason={code} />)
    expect(container).toBeEmptyDOMElement()
  })
})
