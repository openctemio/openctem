import { render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

vi.mock('next/navigation', () => ({ usePathname: () => '/account/security' }))
vi.mock('@/components/link', () => ({
  default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}))
vi.mock('../../api/use-security-attention', () => ({ useSecurityAttention: () => false }))
vi.mock('../account-sign-out', () => ({
  AccountSignOut: ({ className }: { className?: string }) => (
    <button type="button" className={className}>
      Sign out
    </button>
  ),
}))

import { AccountRail } from '../account-rail'

describe('AccountRail', () => {
  const props = { name: 'An Nguyen', email: 'an.nguyen@example.com' }

  it('names whose account it is: avatar initials, name and address', () => {
    render(<AccountRail {...props} />)
    expect(screen.getByText('An Nguyen')).toBeInTheDocument()
    expect(screen.getByText('an.nguyen@example.com')).toBeInTheDocument()
    expect(screen.getByText('AN')).toBeInTheDocument()
  })

  it('links the four pages and marks the open one', () => {
    render(<AccountRail {...props} />)
    const nav = screen.getByRole('navigation', { name: 'Your account' })
    const links = Array.from(nav.querySelectorAll('a')).map((a) => a.getAttribute('href'))
    expect(links).toEqual([
      '/account',
      '/account/security',
      '/account/preferences',
      '/account/organizations',
    ])
    expect(screen.getByRole('link', { name: /Security/ })).toHaveAttribute('aria-current', 'page')
  })

  it('shows a dot with an accessible text on Security when it needs attention', () => {
    render(<AccountRail {...props} securityAttention />)
    expect(screen.getByRole('link', { name: /Security/ })).toHaveAccessibleName(
      /Security.*two-factor authentication/i
    )
  })

  it('shows no dot when Security is fine', () => {
    render(<AccountRail {...props} />)
    expect(screen.getByRole('link', { name: /Security/ })).toHaveAccessibleName('Security')
  })

  it('has Sign out, and cuts a very long name and address instead of breaking the rail', () => {
    render(<AccountRail name={'N'.repeat(120)} email={'e'.repeat(120) + '@example.com'} />)
    expect(screen.getByRole('button', { name: 'Sign out' })).toBeInTheDocument()
    expect(screen.getByText('N'.repeat(120))).toHaveClass('truncate')
  })
})
