import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import { LearnMoreLink } from '../learn-more-link'
import { DOCS, docsUrl } from '@/lib/docs-links'

vi.mock('@/context/brand-provider', () => ({
  useDocsHref: () => (h: string) =>
    h.replace('https://docs.openctem.io', 'https://docs.example.com'),
}))

describe('LearnMoreLink', () => {
  it('opens the DOCS entry through the brand docs site in a new tab', () => {
    render(<LearnMoreLink topic="sensors.install" />)
    const link = screen.getByRole('link', { name: /Learn more/ })
    expect(link).toHaveAttribute('href', 'https://docs.example.com/install/')
    expect(link).toHaveAttribute('target', '_blank')
    expect(link).toHaveAttribute('rel', 'noopener noreferrer')
  })
})

describe('docsUrl', () => {
  it('resolves a dotted DOCS path', () => {
    expect(docsUrl('ci.githubApp')).toBe(DOCS.ci.githubApp)
    expect(docsUrl('validation.overview')).toBe(DOCS.validation.overview)
  })
})
