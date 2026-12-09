import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import { ClassificationBadges } from '../classification-badges'
import type { AssetAttribution } from '../../lib/attribution'

const attributionMock = vi.hoisted(() => ({
  calls: [] as (string | null)[],
  value: undefined as AssetAttribution | undefined,
}))

vi.mock('../../hooks/use-asset-attribution', () => ({
  useAssetAttribution: (id: string | null) => {
    attributionMock.calls.push(id)
    return { attribution: id ? attributionMock.value : undefined }
  },
}))

import { AssetScopeChip, triageFromAttribution } from '../asset-scope-chip'

function attribution(overrides: Partial<AssetAttribution>): AssetAttribution {
  return {
    state: 'confirmed',
    confidence: 80,
    recorded: true,
    human_decided: false,
    active_checks_allowed: true,
    evidence: [],
    ...overrides,
  }
}

describe('ClassificationBadges, labelled (asset header)', () => {
  it('names each value and puts a set zone last', () => {
    const { container } = render(
      <ClassificationBadges scope="cloud" exposure="public" criticality="medium" labelled />
    )
    const text = container.textContent ?? ''
    expect(text).toContain('Criticality:')
    expect(text).toContain('Exposure:')
    expect(text).toContain('Zone:')
    expect(text.indexOf('Criticality:')).toBeLessThan(text.indexOf('Exposure:'))
    expect(text.indexOf('Exposure:')).toBeLessThan(text.indexOf('Zone:'))
    expect(screen.getByText('Exposure: Public')).toBeInTheDocument()
    // Public exposure is a caution-tone chip (research/266).
    expect(container.querySelector('[data-slot="tone-chip"][data-value="public"]')).toHaveAttribute(
      'data-tone',
      'caution'
    )
  })

  it('hides the default zone, so a public website never reads "Zone: Internal"', () => {
    const { container } = render(
      <ClassificationBadges scope="internal" exposure="public" criticality="medium" labelled />
    )
    expect(container.textContent).not.toContain('Zone:')
    expect(screen.queryByText('Internal')).not.toBeInTheDocument()
  })

  it('stays compact without labels (lists)', () => {
    const { container } = render(
      <ClassificationBadges scope="internal" exposure="public" criticality="medium" />
    )
    expect(container.textContent).not.toContain('Zone:')
  })

  it('draws criticality without a solid fill in a header and in a list; only a header is never cut at 200 px', () => {
    const { container, unmount } = render(
      <ClassificationBadges scope="internal" exposure="public" criticality="critical" labelled />
    )
    let tag = container.querySelector('[data-slot="tag"]') as HTMLElement
    expect(tag.className).not.toContain('bg-lvl-4-bg')
    expect(tag.className).toContain('max-w-full')
    expect(tag.className).not.toContain('max-w-[200px]')
    unmount()
    const list = render(
      <ClassificationBadges scope="internal" exposure="public" criticality="critical" />
    )
    tag = list.container.querySelector('[data-slot="tag"]') as HTMLElement
    // One look everywhere: a list row has no solid fill either, and keeps the 200 px cap.
    expect(tag.className).not.toContain('bg-lvl-4-bg')
    expect(tag.className).toContain('max-w-[200px]')
  })
})

describe('AssetScopeChip', () => {
  beforeEach(() => {
    attributionMock.calls = []
    attributionMock.value = undefined
  })

  it('uses the list row triage and does not fetch', () => {
    render(
      <AssetScopeChip
        asset={{
          id: 'a1',
          triage: {
            attributionState: 'confirmed',
            confidence: 100,
            humanDecided: false,
            scanAllowed: true,
            scopeStatus: 'in_scope',
          },
        }}
      />
    )
    expect(screen.getByText('In scope')).toBeInTheDocument()
    expect(attributionMock.calls.every((id) => id === null)).toBe(true)
  })

  it('without row triage, reads the attribution: passive only for a discovered, uncovered asset', () => {
    attributionMock.value = attribution({
      state: 'discovered',
      active_checks_allowed: false,
      active_checks_blocked_by: 'discovered',
      blocked_code: 'no_entry',
    })
    render(<AssetScopeChip asset={{ id: 'a2' }} />)
    expect(attributionMock.calls).toContain('a2')
    expect(screen.getByText('Not in scope')).toBeInTheDocument()
  })

  it('without row triage, a scannable asset no entry covers is not called in scope', () => {
    attributionMock.value = attribution({
      active_checks_allowed: true,
      scope_status: 'out_of_scope',
    })
    render(<AssetScopeChip asset={{ id: 'a5' }} />)
    expect(screen.queryByText('In scope')).toBeNull()
    expect(screen.getByText('Not in scope')).toBeInTheDocument()
  })

  it('an excluded asset reads Excluded', () => {
    attributionMock.value = attribution({ active_checks_allowed: false, blocked_code: 'excluded' })
    render(<AssetScopeChip asset={{ id: 'a3' }} />)
    expect(screen.getByText('Excluded')).toBeInTheDocument()
  })

  it('renders nothing until the answer is known (no guess)', () => {
    const { container } = render(<AssetScopeChip asset={{ id: 'a4' }} />)
    expect(container).toBeEmptyDOMElement()
  })

  it('maps a blocked answer without a code to "no entry"', () => {
    expect(
      triageFromAttribution(attribution({ active_checks_allowed: false })).scanRefusalCode
    ).toBe('no_entry')
    expect(triageFromAttribution(attribution({})).scanRefusalCode).toBeUndefined()
  })
})
