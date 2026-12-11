import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

vi.mock('next/navigation', () => ({
  usePathname: () => '/account/preferences',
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

import AccountPagesLayout from '../layout'

describe('Account and Your membership', () => {
  it('Account points to Settings, Your membership (no merge, one link each way)', () => {
    render(
      <AccountPagesLayout>
        <div>page</div>
      </AccountPagesLayout>
    )
    const link = screen.getByRole('link', { name: 'Settings, Your membership' })
    expect(link).toHaveAttribute('href', '/settings/me')
  })
})
