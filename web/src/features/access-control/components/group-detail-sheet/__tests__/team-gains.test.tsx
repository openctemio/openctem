import { describe, it, expect, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import { TeamGains } from '../team-gains'

const roles = vi.fn()
const campaignRoles = vi.fn()

vi.mock('../../../api/use-group-roles', () => ({
  useGroupRoles: () => ({ roles: roles(), error: undefined, isLoading: false, mutate: vi.fn() }),
}))
vi.mock('../../../api/use-group-campaign-roles', () => ({
  useGroupCampaignRoles: () => ({ campaignRoles: campaignRoles(), isLoading: false }),
}))

describe('what joining a team grants', () => {
  it('says a tester group on a campaign makes the new member a tester there', () => {
    roles.mockReturnValue([{ role_id: 'r1', name: 'Analyst', privileged: false, created_at: '' }])
    campaignRoles.mockReturnValue([{ role: 'tester', campaigns: 2 }])
    render(<TeamGains groupId="g1" enabled />)
    expect(screen.getByTestId('add-member-gains')).toHaveTextContent(
      'The roles of this team: Analyst'
    )
    expect(screen.getByTestId('add-member-gains-campaign')).toHaveTextContent(
      '2 pentest campaigns as Tester'
    )
  })

  it('names one campaign in the singular and adds nothing when the team is on none', () => {
    roles.mockReturnValue([])
    campaignRoles.mockReturnValue([{ role: 'observer', campaigns: 1 }])
    const { rerender } = render(<TeamGains groupId="g1" enabled />)
    expect(screen.getByTestId('add-member-gains-campaign')).toHaveTextContent(
      '1 pentest campaign as Observer'
    )
    campaignRoles.mockReturnValue([])
    rerender(<TeamGains groupId="g1" enabled />)
    expect(screen.queryByTestId('add-member-gains-campaign')).toBeNull()
    expect(screen.getByTestId('add-member-gains')).toHaveTextContent('assets this team owns')
  })

  it('a full-data team says it gives all the data', () => {
    roles.mockReturnValue([])
    campaignRoles.mockReturnValue([])
    render(<TeamGains groupId="g1" enabled carriesFullData />)
    expect(screen.getByTestId('add-member-gains')).toHaveTextContent('all the data')
  })
})
