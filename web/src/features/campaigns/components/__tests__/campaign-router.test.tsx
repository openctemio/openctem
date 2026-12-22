/**
 * /campaigns/<id> is the one address of a campaign: the server says the kind,
 * the page for that kind opens, and anything the person may not read is the
 * same "not found" whatever the reason.
 */
import { describe, expect, it, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import { ApiClientError } from '@/lib/api/error-handler'

const state = vi.hoisted(() => ({
  kind: undefined as { kind: 'test' | 'fix'; id: string; name: string } | undefined,
  error: undefined as unknown,
  loading: false,
}))

vi.mock('../../api/campaigns-api', async (orig) => ({
  ...(await orig<typeof import('../../api/campaigns-api')>()),
  useCampaignKind: () => ({ data: state.kind, error: state.error, isLoading: state.loading }),
}))
vi.mock('@/features/pentest/components/test-campaign-page', () => ({
  default: () => <div>test campaign page</div>,
}))
vi.mock('@/features/remediation/components/campaign-detail', () => ({
  CampaignDetail: ({ campaignId }: { campaignId: string }) => <div>fix campaign {campaignId}</div>,
}))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), prefetch: vi.fn() }),
  usePathname: () => '/campaigns/c1',
  useSearchParams: () => new URLSearchParams(),
}))

import { CampaignRouter } from '../campaign-router'

beforeEach(() => {
  state.kind = undefined
  state.error = undefined
  state.loading = false
})

describe('CampaignRouter', () => {
  it('opens the Test campaign page for a Test campaign', () => {
    state.kind = { kind: 'test', id: 'c1', name: 'Q3' }
    render(<CampaignRouter id="c1" />)
    expect(screen.getByText('test campaign page')).toBeInTheDocument()
  })

  it('opens the Fix campaign page for a Fix campaign', () => {
    state.kind = { kind: 'fix', id: 'c2', name: 'Patch' }
    render(<CampaignRouter id="c2" />)
    expect(screen.getByText('fix campaign c2')).toBeInTheDocument()
  })

  it('shows nothing of either page while the kind loads', () => {
    state.loading = true
    render(<CampaignRouter id="c1" />)
    expect(screen.queryByText('test campaign page')).toBeNull()
    expect(screen.queryByText(/fix campaign/)).toBeNull()
  })

  it('a 404 offers the way back to Campaigns and names no reason', () => {
    state.error = new ApiClientError('Campaign not found', 'NOT_FOUND', 404)
    render(<CampaignRouter id="c3" />)
    expect(screen.queryByText('test campaign page')).toBeNull()
    expect(screen.getByRole('link', { name: /campaigns/i })).toHaveAttribute('href', '/campaigns')
  })
})
