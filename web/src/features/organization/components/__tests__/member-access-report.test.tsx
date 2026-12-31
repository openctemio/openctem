import { describe, it, expect } from 'vitest'
import { render, screen } from '@testing-library/react'
import { I18nProvider } from '@/context/i18n-provider'
import { MemberAccessReportView } from '../member-access-report'
import type { MemberAccessReport } from '../../types/member.types'

const base: MemberAccessReport = {
  membership_id: 'm1',
  user_id: 'u1',
  status: 'active',
  roles: [],
  groups: [],
  api_keys: [],
  campaigns: [],
  direct_grants: 0,
  visible_assets: 0,
  owned_scans: [],
  owned_report_schedules: [],
  owned_workflows: [],
  assigned_findings: 0,
  owned_assets: 0,
  owned_tasks: 0,
  owned_campaigns: 0,
}

describe('MemberAccessReportView', () => {
  it('lists the service account keys the member minted and says they are revoked', () => {
    render(
      <MemberAccessReportView
        report={{
          ...base,
          service_account_keys: [
            { id: 'k1', name: 'siem-export', status: 'active', detail: 'SIEM' },
          ],
        }}
      />
    )
    expect(screen.getAllByText('Service account keys').length).toBeGreaterThan(0)
    expect(screen.getByText('siem-export')).toBeInTheDocument()
    expect(screen.getByText(/revoked when the member is removed/i)).toBeInTheDocument()
  })

  it('says All for a person who sees every asset, never 0', () => {
    render(<MemberAccessReportView report={{ ...base, full_data: true, visible_assets: 0 }} />)
    const stat = screen.getByText('Visible assets').closest('[data-slot="detail-stat"]')
    expect(stat).toHaveTextContent('All')
    expect(stat).not.toHaveTextContent('0')
  })

  it('counts the assets of everyone else', () => {
    render(<MemberAccessReportView report={{ ...base, full_data: false, visible_assets: 4 }} />)
    const stat = screen.getByText('Visible assets').closest('[data-slot="detail-stat"]')
    expect(stat).toHaveTextContent('4')
    expect(stat).not.toHaveTextContent('All')
  })

  it('writes every empty list in the reader language, never "none"', async () => {
    render(
      <I18nProvider locale="vi">
        <MemberAccessReportView report={base} />
      </I18nProvider>
    )
    expect((await screen.findAllByText('Không có')).length).toBeGreaterThan(0)
    expect(screen.queryByText('none')).toBeNull()
  })

  it('says in the reader language that a disabled person keeps their access frozen', async () => {
    render(
      <I18nProvider locale="vi">
        <MemberAccessReportView report={{ ...base, status: 'suspended' }} />
      </I18nProvider>
    )
    expect(await screen.findByText(/Đang bị vô hiệu hóa/)).toBeInTheDocument()
    expect(screen.queryByText(/Disabled:/)).toBeNull()
  })
})
