/**
 * UX-366: after Mark fixed the dialog says what was done ("1 finding claimed
 * fixed") and the next step for each finding (a queued re-check, or a reviewer
 * under Ready to close for a finding nothing re-checks), never "Each of the 0
 * open findings ..." from the task that changed meanwhile.
 */
import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

import { MarkFixedDialog } from '../components/task-dialogs'
import type { MarkFixedResult, RemediationTask } from '../api/types'

vi.mock('../api/use-owner-names', () => ({ useOwnerNames: () => ({}) }))

const task = {
  id: 't1',
  version: 2,
  counts: { open: 0, in_progress: 0 },
} as unknown as RemediationTask

function result(over: Partial<MarkFixedResult>): MarkFixedResult {
  return {
    updated: 1,
    skipped: 0,
    failed: 0,
    validations_queued: 0,
    rows: [],
    task,
    ...over,
  }
}

function renderDialog(r: MarkFixedResult) {
  render(
    <MarkFixedDialog task={task} open onOpenChange={() => {}} onConfirm={() => {}} result={r} />
  )
}

describe('MarkFixedDialog result', () => {
  it('names what was done and sends a manual finding to Ready to close', () => {
    renderDialog(result({ updated: 1 }))
    expect(screen.getByText('1 finding claimed fixed.')).toBeInTheDocument()
    expect(screen.queryByText(/Each of the 0 open findings/)).toBeNull()
    expect(screen.queryByText(/0 refused|0 already claimed/)).toBeNull()
    expect(screen.getByText(/it waits under Awaiting verification in Findings/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Open Awaiting verification' })).toHaveAttribute(
      'href',
      '/findings?view=verify'
    )
    expect(screen.queryByText(/Ready to close/)).toBeNull()
    expect(document.body.textContent).not.toMatch(/\b(notified|is told|will be told)\b/)
  })

  it('counts waiting re-checks apart from the ones nothing re-checks', () => {
    renderDialog(result({ updated: 5, validations_queued: 2, validations_waiting: 3 }))
    expect(screen.getByText(/3 re-checks wait and run by themselves/)).toBeInTheDocument()
    expect(screen.queryByText(/Awaiting verification/)).not.toBeInTheDocument()
  })

  it('says a queued re-check closes the finding, without the review step', () => {
    renderDialog(result({ updated: 2, validations_queued: 2 }))
    expect(screen.getByText('2 findings claimed fixed.')).toBeInTheDocument()
    expect(screen.getByText(/2 re-checks are queued/)).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Open Awaiting verification' })).toBeNull()
  })

  it('lists refusals only when there are some', () => {
    renderDialog(
      result({
        updated: 1,
        failed: 1,
        rows: [{ finding_id: 'f2', outcome: 'failed', reason: 'x', code: 'not_allowed' }],
      })
    )
    expect(screen.getByText('1 was refused (reason below).')).toBeInTheDocument()
    expect(screen.getByText('1 finding: This change is not allowed for it')).toBeInTheDocument()
  })

  it('says before the claim where it waits, without promising a message to anyone', () => {
    render(<MarkFixedDialog task={task} open onOpenChange={() => {}} onConfirm={() => {}} />)
    expect(
      screen.getByText(
        /waits? under Awaiting verification until a re-check passes or a person verifies/
      )
    ).toBeInTheDocument()
    expect(screen.queryByText(/checked again on its own/)).toBeNull()
    expect(document.body.textContent).not.toMatch(/\b(notified|is told|will be told)\b/)
  })
})
