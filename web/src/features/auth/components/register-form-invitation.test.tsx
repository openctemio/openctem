import { describe, it, expect, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { I18nProvider } from '@/context/i18n-provider'
import { RegisterForm } from './register-form'
import { useAuthProviders } from '../api/use-auth-providers'

const push = vi.fn()
const registerAction = vi.fn()
vi.mock('../api/use-auth-providers')
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push }),
  useSearchParams: () =>
    new URLSearchParams('email=invited@example.com&returnTo=/invitations/tok123'),
}))
vi.mock('../actions/local-auth-actions', () => ({
  registerAction: (...a: unknown[]) => registerAction(...a),
}))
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

  // The API answers an address that already has an account like a new one, so
  // the sign-in page that follows always says what holds for both.
  it('goes to a sign-in page that knows it follows a registration', async () => {
    registerAction.mockResolvedValue({ success: true, message: 'You can now sign in.' })
    setup('en')
    await userEvent.type(screen.getByLabelText('First name'), 'Alice')
    await userEvent.type(screen.getByLabelText('Last name'), 'Example')
    await userEvent.type(screen.getByLabelText('Password'), 'Long-enough-9-password')
    await userEvent.type(screen.getByLabelText('Confirm password'), 'Long-enough-9-password')
    await userEvent.click(screen.getByRole('button', { name: 'Create account' }))
    await waitFor(() => expect(push).toHaveBeenCalled())
    const to = new URL(String(push.mock.calls[0][0]), 'https://app.example.com')
    expect(to.pathname).toBe('/login')
    expect(to.searchParams.get('registered')).toBe('1')
    expect(to.searchParams.get('email')).toBe('invited@example.com')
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
