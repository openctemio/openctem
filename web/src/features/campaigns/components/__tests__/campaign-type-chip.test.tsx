import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { I18nProvider } from '@/context/i18n-provider'
import { CampaignTypeChip } from '../campaign-type-chip'

const show = (type: string, locale: 'en' | 'vi' = 'en') =>
  render(
    <I18nProvider locale={locale}>
      <CampaignTypeChip type={type} />
    </I18nProvider>
  )

describe('CampaignTypeChip', () => {
  it('names the type of a campaign', () => {
    show('red_team')
    expect(screen.getByText('Red team')).toBeInTheDocument()
  })

  it('reads in Vietnamese too', () => {
    show('vuln_assessment', 'vi')
    expect(screen.queryByText('Vulnerability assessment')).toBeNull()
    expect(screen.getByTestId('campaign-type-chip').textContent?.length).toBeGreaterThan(0)
  })

  it('reads a type this build does not know as words, never the key', () => {
    show('purple_team')
    expect(screen.getByText('Purple team')).toBeInTheDocument()
  })
})
