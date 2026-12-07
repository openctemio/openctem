import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { I18nProvider } from '@/context/i18n-provider'
import { TemplateStatusBadge } from '../template-status-badge'

const show = (status: string | null | undefined) =>
  render(
    <I18nProvider locale="en">
      <TemplateStatusBadge status={status} />
    </I18nProvider>
  )

describe('TemplateStatusBadge', () => {
  it.each([
    ['active', 'Active'],
    ['pending_review', 'Pending review'],
    ['deprecated', 'Deprecated'],
    ['revoked', 'Revoked'],
  ])('shows %s as %s', (status, label) => {
    show(status)
    expect(screen.getByText(label)).toBeInTheDocument()
  })

  it.each([[null], [undefined], [''], ['archived'], ['toString'], ['__proto__']])(
    'a status of %s reads Unknown instead of failing the list',
    (status) => {
      show(status as string | null | undefined)
      expect(screen.getByText('Unknown')).toBeInTheDocument()
    }
  )
})
