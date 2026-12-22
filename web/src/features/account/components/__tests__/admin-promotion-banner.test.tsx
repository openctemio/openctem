import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

import { get } from '@/lib/api/client'
import { useProfile } from '../../api/use-profile'
import { AdminPromotionBanner } from '../admin-promotion-banner'

vi.mock('../../api/use-profile', () => ({ useProfile: vi.fn() }))
vi.mock('@/lib/api/client', () => ({ get: vi.fn(), post: vi.fn(), put: vi.fn() }))
const nav = vi.hoisted(() => ({ pathname: '/' }))
vi.mock('next/navigation', () => ({ usePathname: () => nav.pathname }))

function profile(expiresAt?: string) {
  vi.mocked(useProfile).mockReturnValue({
    profile: { id: 'u1', admin_promotion_expires_at: expiresAt },
  } as unknown as ReturnType<typeof useProfile>)
}

describe('AdminPromotionBanner', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    nav.pathname = '/'
  })

  it('shows a waiting promotion from the profile, with no request of its own', () => {
    profile('2099-01-01T00:00:00Z')
    render(<AdminPromotionBanner />)
    expect(screen.getByRole('link', { name: 'Open' })).toHaveAttribute('href', '/admin-promotion')
    expect(get).not.toHaveBeenCalled()
  })

  it('is hidden when nothing waits and on the page itself', () => {
    profile()
    const { rerender } = render(<AdminPromotionBanner />)
    expect(screen.queryByTestId('admin-promotion-banner')).toBeNull()
    profile('2099-01-01T00:00:00Z')
    nav.pathname = '/admin-promotion'
    rerender(<AdminPromotionBanner />)
    expect(screen.queryByTestId('admin-promotion-banner')).toBeNull()
  })

  it('waits for the session', () => {
    profile()
    render(<AdminPromotionBanner enabled={false} />)
    expect(useProfile).toHaveBeenCalledWith(false)
  })
})
