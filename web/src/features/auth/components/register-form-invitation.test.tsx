import { describe, it, expect, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

import { I18nProvider } from '@/context/i18n-provider'
import { RegisterForm } from './register-form'
import { useAuthProviders } from '../api/use-auth-providers'

vi.mock('../api/use-auth-providers')
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn() }),
  useSearchParams: () =>
    new URLSearchParams('email=invited@example.com&returnTo=/invitations/tok123'),
}))
vi.mock('../actions/local-auth-actions', () => ({ registerAction: vi.fn() }))
vi.mock('../actions/social-auth-actions', () => ({ initiateSocialLogin: vi.fn() }))

function setup(locale: 'en' | 'vi') {
  vi.mocked(useAuthProviders).mockReturnValue({
    data: { social: {} },
  } as unknown as ReturnType<typeof useAuthProviders>)
  return render(
    <I18nProvider locale={locale}>
      <RegisterForm />
    </I18nProvider>
  )
}

describe('RegisterForm from an invitation', () => {
  it('shows the invited address read-only, with a way to use another account', () => {
    setup('en')
    const email = screen.getByLabelText('Email')
    expect(email).toHaveAttribute('readonly')
    expect(email).toHaveValue('invited@example.com')
    expect(screen.getByRole('link', { name: /Sign in with a different account/ })).toBeTruthy()
  })

  it('lists the family name first in Vietnamese, in the page and the keyboard order', () => {
    setup('vi')
    const family = document.querySelector('input[autocomplete="family-name"]') as HTMLElement
    const given = document.querySelector('input[autocomplete="given-name"]') as HTMLElement
    expect(family.compareDocumentPosition(given) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
  })

  it('lists the given name first in English', () => {
    setup('en')
    const family = document.querySelector('input[autocomplete="family-name"]') as HTMLElement
    const given = document.querySelector('input[autocomplete="given-name"]') as HTMLElement
    expect(given.compareDocumentPosition(family) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
  })
})
