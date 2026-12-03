/**
 * A section written once for a drawer and a page draws in the page's style
 * on a page (flat block, label beside value at the rail's x) and in the
 * drawer's style in a drawer, also a drawer opened from a page. The asset
 * page's "How we found this" mixed both looks on one tab.
 */
import { describe, it, expect, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { FileText } from 'lucide-react'
import { DetailField, DetailFieldGrid, DetailSection } from '../detail-sheet'
import { DetailSectionList } from '../detail/detail-section-block'
import { DetailSheet } from '../detail-sheet-layout'
import { KeyValueList } from '../text-layout'

vi.mock('@/hooks/use-mobile', () => ({ useIsMobile: () => false }))

function Sections() {
  return (
    <DetailSection title="Affected package" icon={FileText}>
      <DetailFieldGrid>
        <DetailField label="Package">libc6</DetailField>
      </DetailFieldGrid>
      <KeyValueList items={[{ key: 'm', label: 'Method', value: 'Sensor' }]} />
    </DetailSection>
  )
}

describe('detail surface', () => {
  it('draws page sections and rows inside DetailSectionList', () => {
    const { container } = render(
      <DetailSectionList>
        <Sections />
      </DetailSectionList>
    )
    expect(screen.getByRole('heading', { level: 2, name: 'Affected package' })).toBeInTheDocument()
    expect(container.querySelector('[data-slot="detail-section-block"] svg')).toBeNull()
    const rows = container.querySelectorAll('[data-slot="property-row"]')
    expect([...rows].map((r) => r.querySelector('dt')?.textContent)).toEqual(['Package', 'Method'])
    expect(container.querySelector('[data-slot="key-value-list"]')).toBeNull()
  })

  it('keeps the drawer look in a drawer opened from a page', () => {
    render(
      <DetailSectionList>
        <DetailSheet open onOpenChange={() => {}} header={<span>Header</span>}>
          <Sections />
        </DetailSheet>
      </DetailSectionList>
    )
    expect(screen.getByRole('heading', { level: 3, name: 'Affected package' })).toBeInTheDocument()
    expect(document.querySelector('[data-slot="property-row"]')).toBeNull()
    expect(document.querySelector('[data-slot="key-value-list"]')).not.toBeNull()
  })

  it('pages draw no framed cards or ad-hoc headings in their sections', () => {
    // Sections of the finding and asset pages that once drew their own card or h3.
    const files = [
      'src/features/findings/components/detail/remediation-tab.tsx',
      'src/features/findings/components/detail/mobilization-brief-card.tsx',
      'src/features/scan-windows/components/asset-scan-window-card.tsx',
      'src/features/assets/components/asset-attribution-section.tsx',
    ]
    const offenders = files.filter((f) => {
      const src = readFileSync(join(process.cwd(), f), 'utf8')
      return /<h3\b|<Card\b|rounded-lg border bg-muted\/30 p-4|border-dashed p-4|grid-cols-\[6\.5rem/.test(
        src
      )
    })
    expect(offenders).toEqual([])
  })
})
