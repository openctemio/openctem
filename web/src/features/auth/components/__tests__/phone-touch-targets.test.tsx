/**
 * UX-001: on a phone the sign-in page's text links are at least 36 px tall
 * (MVP standard): Sign up and the terms and privacy links get vertical
 * padding below the sm breakpoint, without changing the line they sit in.
 */
import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

vi.mock('@/context/i18n-provider', () => ({
  useTranslation: () => ({ t: (_k: string, f?: string) => f ?? '' }),
}))
vi.mock('../../hooks/use-can-self-register', () => ({
  useCanSelfRegister: () => ({ canRegister: true, canRequestAccess: false }),
}))

import { SignUpPrompt } from '../sign-up-prompt'
import { LegalNotice } from '../legal-notice'

describe('phone touch targets on the sign-in page', () => {
  it('pads Sign up on a phone', () => {
    render(<SignUpPrompt />)
    expect(screen.getByRole('link', { name: 'Sign up' }).className).toMatch(/max-sm:py-2\.5/)
  })
  it('pads the terms and privacy links on a phone', () => {
    render(
      <LegalNotice
        kind="signIn"
        termsUrl="https://example.com/t"
        privacyUrl="https://example.com/p"
      />
    )
    for (const link of screen.getAllByRole('link')) {
      expect(link.className).toMatch(/max-sm:py-2\.5/)
    }
  })
})
