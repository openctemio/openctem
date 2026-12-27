/**
 * RegisterForm rendered all three social buttons on every deployment.
 *
 * LoginForm has always filtered them against GET /auth/providers, so a
 * deployment with no OAuth credentials showed no buttons on the login page —
 * and three dead ones on the register page. Clicking one there sends the user
 * to an authorize endpoint that is not registered.
 *
 * The API-side half of this is api#391, which stops /auth/providers
 * advertising a provider whose routes are not live. That fix cannot reach this
 * form, because this form never asked.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderTypedEarly, typeInto } from '@/test/__tests__/typed-early'

import { RegisterForm } from './register-form'
import { useAuthProviders } from '../api/use-auth-providers'
import { registerAction } from '../actions/local-auth-actions'

vi.mock('../api/use-auth-providers')
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
}))
vi.mock('../actions/local-auth-actions', () => ({ registerAction: vi.fn() }))
vi.mock('../actions/social-auth-actions', () => ({ initiateSocialLogin: vi.fn() }))

const mockUseAuthProviders = vi.mocked(useAuthProviders)

function mockProviders(social: Record<string, boolean> | undefined) {
  mockUseAuthProviders.mockReturnValue({
    data: { social },
  } as unknown as ReturnType<typeof useAuthProviders>)
}

// Matched loosely on purpose: each brand icon renders its own <title>, so the
// accessible name is the provider name twice ("GoogleGoogle"). That duplicate
// label is a separate a11y nit; pinning the exact string here would make this
// test fail the day someone fixes it.
function socialButtonNames() {
  return ['Google', 'GitHub', 'Microsoft'].filter(
    (name) => screen.queryByRole('button', { name: new RegExp(name, 'i') }) !== null
  )
}

describe('RegisterForm social buttons', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('renders no social buttons when the API advertises none', () => {
    mockProviders({ google: false, github: false, microsoft: false })
    render(<RegisterForm />)

    expect(
      socialButtonNames(),
      'a button here sends the user to an OAuth route that is not registered'
    ).toEqual([])
  })

  it('puts the providers after the form, as sign-in does', () => {
    mockProviders({ google: true, github: true, microsoft: false })
    render(<RegisterForm />)

    const submit = screen.getByRole('button', { name: 'Create account' })
    const google = screen.getByRole('button', { name: /Google/ })
    expect(submit.compareDocumentPosition(google) & Node.DOCUMENT_POSITION_FOLLOWING).toBe(
      Node.DOCUMENT_POSITION_FOLLOWING
    )
    expect(screen.getByText('Or sign up with')).toBeInTheDocument()
  })

  it('renders only the providers the API advertises', () => {
    mockProviders({ google: true, github: false, microsoft: false })
    render(<RegisterForm />)

    expect(socialButtonNames()).toEqual(['Google'])
  })

  it('renders nothing while the provider list is still loading', () => {
    mockUseAuthProviders.mockReturnValue({
      data: undefined,
    } as unknown as ReturnType<typeof useAuthProviders>)
    const { container } = render(<RegisterForm />)

    expect(socialButtonNames(), 'buttons must not flash in before we know which ones work').toEqual(
      []
    )
    // Their place is held (a skeleton of the grid), so the form below does not move.
    expect(container.querySelector('[data-slot="social-providers-pending"]')).not.toBeNull()
  })

  // The API contract says `social` is always present, but a proxy error page or
  // a partial response can omit it. Indexing it unguarded throws a TypeError
  // that takes the whole registration page down — a login-availability outage
  // caused by a cosmetic detail.
  it('survives a response with no social field', () => {
    mockProviders(undefined)
    expect(() => render(<RegisterForm />)).not.toThrow()
    expect(socialButtonNames()).toEqual([])
  })

  it('sends nothing more while the next page opens', async () => {
    mockProviders({ google: false, github: false, microsoft: false })
    vi.mocked(registerAction).mockReset()
    vi.mocked(registerAction).mockResolvedValue({ success: true } as Awaited<
      ReturnType<typeof registerAction>
    >)
    const user = userEvent.setup()
    render(<RegisterForm />)
    await user.type(screen.getByLabelText('First name'), 'Jane')
    await user.type(screen.getByLabelText('Last name'), 'Doe')
    await user.type(screen.getByLabelText('Email'), 'jane@example.com')
    await user.type(screen.getByLabelText('Password'), 'Correct-Horse-9')
    const confirm = screen.getByLabelText('Confirm password')
    await user.type(confirm, 'Correct-Horse-9{Enter}')
    await waitFor(() => expect(registerAction).toHaveBeenCalled())
    await new Promise((resolve) => setTimeout(resolve, 50))
    fireEvent.submit(confirm.closest('form')!)
    await new Promise((resolve) => setTimeout(resolve, 50))
    expect(registerAction).toHaveBeenCalledTimes(1)
    vi.mocked(registerAction).mockReset()
  })

  it('keeps the cursor and the typed text while it waits and after a refusal', async () => {
    mockProviders({ google: false, github: false, microsoft: false })
    let answer: (r: unknown) => void = () => {}
    vi.mocked(registerAction).mockReset()
    vi.mocked(registerAction).mockReturnValue(
      new Promise((resolve) => (answer = resolve as (r: unknown) => void)) as ReturnType<
        typeof registerAction
      >
    )
    const user = userEvent.setup()
    render(<RegisterForm />)
    await user.type(screen.getByLabelText('First name'), 'Jane')
    await user.type(screen.getByLabelText('Last name'), 'Doe')
    await user.type(screen.getByLabelText('Email'), 'jane@example.com')
    await user.type(screen.getByLabelText('Password'), 'Correct-Horse-9')
    const confirm = screen.getByLabelText('Confirm password')
    await user.type(confirm, 'Correct-Horse-9{Enter}{Enter}{Enter}')
    await waitFor(() => expect(registerAction).toHaveBeenCalled())
    fireEvent.submit(confirm.closest('form')!)
    expect(confirm).toHaveFocus()
    expect(confirm).toBeEnabled()
    expect(confirm).toHaveAttribute('readonly')
    expect(confirm.closest('form')).toHaveAttribute('aria-busy', 'true')
    answer({ success: false, code: 'INTERNAL', error: 'x' })
    await waitFor(() => expect(confirm).not.toHaveAttribute('readonly'))
    await user.keyboard('0')
    expect(confirm).toHaveValue('Correct-Horse-90')
    expect(registerAction).toHaveBeenCalledTimes(1)
  })

  it('keeps and sends what was typed before the page was live', async () => {
    mockProviders({ google: false, github: false, microsoft: false })
    vi.mocked(registerAction).mockReset()
    vi.mocked(registerAction).mockResolvedValue({ success: false, code: 'INTERNAL', error: 'x' })
    renderTypedEarly(<RegisterForm />, (page) => {
      typeInto(page, '[name="firstName"]', 'Jane')
      typeInto(page, '[name="lastName"]', 'Doe')
      typeInto(page, '[name="email"]', 'jane@example.com')
      typeInto(page, '[name="password"]', 'Correct-Horse-9')
    })
    const user = userEvent.setup()
    await user.type(screen.getByLabelText('Confirm password'), 'Correct-Horse-9{Enter}')
    await waitFor(() => expect(registerAction).toHaveBeenCalledTimes(1))
    const sent = JSON.stringify(vi.mocked(registerAction).mock.calls[0])
    for (const typed of ['Jane', 'Doe', 'jane@example.com', 'Correct-Horse-9'])
      expect(sent).toContain(typed)
    expect(screen.getByLabelText('First name')).toHaveValue('Jane')
  })
})
