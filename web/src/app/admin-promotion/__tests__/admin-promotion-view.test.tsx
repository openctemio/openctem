import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { ApiClientError } from '@/lib/api/error-handler'
import {
  acceptAdminPromotion,
  declineAdminPromotion,
  useAdminPromotion,
} from '@/features/account/api/use-admin-promotion'
import { clearAdminPromotionToken } from '@/features/account/lib/admin-promotion-token'
import { AdminPromotionView } from '../admin-promotion-view'

vi.mock('@/features/account/api/use-admin-promotion', () => ({
  useAdminPromotion: vi.fn(),
  acceptAdminPromotion: vi.fn(),
  declineAdminPromotion: vi.fn(),
}))

const TOKEN = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ'
const pending = {
  role: 'ops_admin' as const,
  requested_by_email: 'owner@example.com',
  expires_at: '2030-01-01T00:00:00Z',
}

function withLink() {
  window.history.replaceState(null, '', `/admin-promotion#token=${TOKEN}`)
}

describe('AdminPromotionView', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    clearAdminPromotionToken()
    vi.mocked(useAdminPromotion).mockReturnValue({
      pending,
      error: undefined,
      isLoading: false,
      mutate: vi.fn(),
    } as never)
  })

  it('asks a visitor without a session to sign in and keeps the token', () => {
    withLink()
    render(<AdminPromotionView hasSession={false} />)
    expect(screen.getByRole('link', { name: 'Sign in' })).toHaveAttribute(
      'href',
      '/login?returnTo=%2Fadmin-promotion'
    )
    expect(window.location.hash).toBe('')
  })

  it('accepts with the token and a fresh code', async () => {
    withLink()
    vi.mocked(acceptAdminPromotion).mockResolvedValue(undefined)
    render(<AdminPromotionView hasSession />)
    expect(await screen.findByText(/owner@example.com asked/)).toBeInTheDocument()
    await userEvent.type(screen.getByLabelText(/Code from your authenticator app/), '123456')
    expect(acceptAdminPromotion).toHaveBeenCalledWith(TOKEN, '123456')
    expect(await screen.findByText('You accepted')).toBeInTheDocument()
  })

  it('says the link does not work when the API answers 404', async () => {
    withLink()
    vi.mocked(declineAdminPromotion).mockRejectedValue(
      new ApiClientError('Not found', 'NOT_FOUND', 404)
    )
    render(<AdminPromotionView hasSession />)
    await userEvent.click(await screen.findByRole('button', { name: 'Decline' }))
    expect(await screen.findByText('This link does not work')).toBeInTheDocument()
  })

  it('without a token shows the link problem and reads nothing', () => {
    window.history.replaceState(null, '', '/admin-promotion')
    render(<AdminPromotionView hasSession />)
    expect(screen.getByText('This link does not work')).toBeInTheDocument()
    expect(useAdminPromotion).toHaveBeenLastCalledWith(false)
  })
})
