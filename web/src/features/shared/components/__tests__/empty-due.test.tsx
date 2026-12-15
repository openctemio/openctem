/**
 * A missing due date is one value with one wording on every list, sheet and
 * card: the shared EmptyDue ("No due date" in its hover text), whether the
 * date is an SLA deadline, a campaign due date or a task deadline.
 */
import { describe, expect, it } from 'vitest'
import { render } from '@testing-library/react'
import { I18nProvider } from '@/context/i18n-provider'
import { DueLabel } from '@/components/dashboard-kit/due-label'
import { SLAIndicator } from '@/features/pentest/components/sla-indicator'
import { CampaignDue } from '@/features/remediation/components/campaign-bits'
import { DeadlinePill } from '@/features/remediation-hub/components/task-bits'
import { EmptyDue } from '../empty-due'
import type { RemediationCampaign } from '@/features/remediation/api/use-remediation-campaigns'
import type { RemediationTask } from '@/features/remediation-hub/api/types'

function emptyDueTitles(node: React.ReactElement): (string | null)[] {
  const { container } = render(<I18nProvider locale="en">{node}</I18nProvider>)
  return [...container.querySelectorAll('[data-slot="empty-cell"]')].map((e) =>
    e.getAttribute('title')
  )
}

describe('EmptyDue', () => {
  it('is the shared empty cell with the one wording', () => {
    expect(emptyDueTitles(<EmptyDue />)).toEqual(['No due date'])
  })

  it('is what every due-date piece draws when there is no date', () => {
    expect(emptyDueTitles(<DueLabel dueAt={null} />)).toEqual(['No due date'])
    expect(emptyDueTitles(<SLAIndicator status={'open' as never} />)).toEqual(['No due date'])
    expect(
      emptyDueTitles(
        <CampaignDue
          campaign={
            { due_date: null, is_overdue: false, status: 'active' } as unknown as Pick<
              RemediationCampaign,
              'due_date' | 'is_overdue' | 'status'
            >
          }
        />
      )
    ).toEqual(['No due date'])
    expect(
      emptyDueTitles(
        <DeadlinePill
          task={
            { deadline: null, deadline_source: null } as unknown as Pick<
              RemediationTask,
              'deadline' | 'deadline_source'
            >
          }
        />
      )
    ).toEqual(['No due date'])
  })
})
