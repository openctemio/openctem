import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

vi.mock('next/navigation', () => ({
  usePathname: () => '/settings/me',
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), prefetch: vi.fn() }),
}))
vi.mock('@/context/i18n-provider', () => ({
  useTranslation: () => ({ t: (_k: string, f: string) => f, locale: 'en' }),
}))
vi.mock('@/components/link', () => ({
  default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}))
vi.mock('@/features/shared', () => ({
  SettingsPage: ({ children }: { children: React.ReactNode }) => <div>{children}</div>,
}))

import MembershipLayout from '../layout'

describe('You in this organization', () => {
  it('points back to Account for the profile, security and preferences', () => {
    render(
      <MembershipLayout>
        <div>page</div>
      </MembershipLayout>
    )
    expect(screen.getByRole('link', { name: 'Account' })).toHaveAttribute('href', '/account')
  })
})
