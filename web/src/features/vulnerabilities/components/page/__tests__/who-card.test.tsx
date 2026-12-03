import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { I18nProvider } from '@/context/i18n-provider'
import type { CveExposure } from '../../../types/exposure'
import { WhoCard } from '../why-who'

const exposure = {
  sources: [
    { name: 'tenable_sc', source: 'tenable_sc', assets: 3 },
    { name: 'nuclei', source: 'nuclei', assets: 1 },
  ],
  assets: { impacted: 4 },
  single_source_assets: 0,
} as unknown as CveExposure

describe('Who found it', () => {
  it('shows tool display names, not tool ids', () => {
    render(
      <I18nProvider locale="en">
        <WhoCard exposure={exposure} />
      </I18nProvider>
    )
    expect(screen.getByText('Tenable Security Center')).toBeInTheDocument()
    expect(screen.getByText('Nuclei')).toBeInTheDocument()
    expect(screen.queryByText('tenable_sc')).toBeNull()
  })
})
