import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'

import { SignInAnswer } from '@console/features/admin-console/components/sign-in-answer'
import type { SignInAnswerData } from '@console/features/admin-console/types'
import en from '@/lib/i18n/dictionaries/en/admin.json'
import vi from '@/lib/i18n/dictionaries/vi/admin.json'

// server/docs/specs/refused-sign-ins-stay-visible.md, "Interface".
const ago = (minutes: number) => new Date(Date.now() - minutes * 60_000).toISOString()

function answer(patch: Partial<SignInAnswerData> = {}): SignInAnswerData {
  return {
    cause: 'no_account',
    may_be_hidden: false,
    email_delivery: true,
    refused: [],
    records_available: true,
    records_complete: true,
    kept_days: 30,
    ...patch,
  }
}

describe('SignInAnswer', () => {
  it.each([
    ['no_account', {}, /^No account with this address$/, /Check the spelling/],
    ['blocked', {}, /blocked/, /unblock/i],
    [
      'locked',
      { locked_until: ago(-10) },
      // With the date too when the lock ends after midnight.
      /^New places are refused until .*\d:\d\d/,
      /unlock/i,
    ],
    ['uses_provider', { auth_provider: 'google' }, /signs in with Google$/, /Google button/],
    [
      'uses_organization',
      { auth_provider: 'oidc' },
      /through its organization/,
      /organization's sign-in/,
    ],
    ['password_not_set', {}, /No password has been set/, /reset link/],
    ['email_not_verified', {}, /not verified/, /Send the verification email again/],
    ['email_not_verified', { email_delivery: false }, /not verified/, /cannot send email/],
    ['other_sign_in_refused', {}, /another sign-in was refused/, /Account > Security/],
    ['wrong_password', {}, /wrong password$/, /reset link/],
    ['wrong_code', {}, /code was wrong$/, /backup code/],
    ['nothing_found', {}, /^Nothing stops this account from signing in$/, /Compare the address/],
  ] as const)('says %s in plain words and what to do', (cause, patch, title, next) => {
    const { container } = render(<SignInAnswer answer={answer({ cause, ...patch })} />)
    expect(screen.getByRole('heading')).toHaveTextContent(title)
    expect(container).toHaveTextContent(next)
    if (cause.includes('_')) expect(container).not.toHaveTextContent(cause)
  })

  it('names how the refused tries were made, how often and when, once for each kind', () => {
    render(
      <SignInAnswer
        answer={answer({
          refused: [
            {
              reason: 'password_no_local_password',
              tries: 6,
              first_at: ago(1500),
              last_at: ago(12),
            },
            { reason: 'reset_no_account', tries: 1, first_at: ago(10), last_at: ago(10) },
            { reason: 'reset_from_the_future', tries: 2, first_at: ago(9), last_at: ago(9) },
          ],
        })}
      />
    )
    const [password, reset, unknown] = screen.getAllByRole('listitem')
    expect(password).toHaveTextContent('Tried a password 6 times')
    expect(password).toHaveTextContent('Last 12 minutes ago, first 1 day ago')
    expect(reset).toHaveTextContent('Asked for a new password once, no email was sent')
    expect(reset).not.toHaveTextContent('first')
    expect(unknown).toHaveTextContent('Refused 2 times')
    expect(unknown).not.toHaveTextContent('reset_from_the_future')
  })

  it('tells no refused try from a wrong password that is on the account', () => {
    const { rerender } = render(<SignInAnswer answer={answer({ cause: 'nothing_found' })} />)
    expect(screen.getByText('No refused try in the last 30 days')).toBeInTheDocument()
    const failed = answer({ cause: 'wrong_password', last_failure_at: ago(8) })
    rerender(<SignInAnswer answer={failed} linkToAccount />)
    expect(screen.queryByText(/No refused try/)).toBeNull()
    expect(screen.getByText(/Last wrong password or code/)).toHaveTextContent('8 minutes ago')
    // The account's page has a field for it.
    rerender(<SignInAnswer answer={failed} />)
    expect(screen.queryByText(/Last wrong password or code|No refused try/)).toBeNull()
  })

  it('says what it does not know', () => {
    const { rerender, container } = render(
      <SignInAnswer answer={answer({ records_complete: false })} />
    )
    expect(container).toHaveTextContent('Some tries were not recorded')
    rerender(
      <SignInAnswer answer={answer({ records_available: false, records_complete: false })} />
    )
    expect(container).toHaveTextContent('The refused tries could not be read')
    expect(container).not.toHaveTextContent('Some tries were not recorded')
    expect(container).not.toHaveTextContent('No refused try')
    rerender(<SignInAnswer answer={answer({ may_be_hidden: true })} />)
    expect(container).toHaveTextContent('It may also belong to a console administrator')
  })

  it('leads to the account from the list, and not from its own page', () => {
    const { rerender } = render(
      <SignInAnswer answer={answer({ cause: 'locked', account_id: 'u/1' })} linkToAccount />
    )
    expect(screen.getByRole('link', { name: 'Open the account' })).toHaveAttribute(
      'href',
      '/users/u%2F1'
    )
    rerender(<SignInAnswer answer={answer({ cause: 'locked', account_id: 'u/1' })} />)
    expect(screen.queryByRole('link')).toBeNull()
  })

  it('shows nothing for a cause it does not know', () => {
    const { container } = render(<SignInAnswer answer={answer({ cause: 'from_the_future' })} />)
    expect(container).toBeEmptyDOMElement()
  })

  it('says that the places the person has used still work while new ones are refused', () => {
    const { container } = render(
      <SignInAnswer answer={answer({ cause: 'locked', locked_until: ago(-10) })} />
    )
    expect(container).toHaveTextContent(
      'Browsers and networks this person has used before still work.'
    )
    expect(container).not.toHaveTextContent('The right password is refused too')
  })

  it('has every text in English and Vietnamese', () => {
    const keys = (d: object) => Object.keys(d).filter((k) => k.startsWith('admin.users.why.'))
    expect(keys(en).length).toBeGreaterThan(25)
    expect(keys(vi)).toEqual(keys(en))
  })
})
