/**
 * Needs attention, the page around the queue: the lead row stands in every
 * state, as on every page of the section, and an inventory without an asset
 * says so instead of "nothing needs attention" or a count of 0.
 */
import { describe, it, expect, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import { AttentionWorkspace } from '../attention-workspace'

const state = vi.hoisted(() => ({
  summary: {} as Record<string, unknown>,
}))

vi.mock('@/lib/permissions', () => ({
  Permission: { AssetsRead: 'assets:read', AssetsWrite: 'assets:write' },
  usePermissions: () => ({ can: () => true }),
  useVisibleSectionTabs: (tabs: unknown[]) => tabs,
}))
vi.mock('../../assets-section-tabs', () => ({ AssetsSectionTabs: () => null }))
vi.mock('../use-attention-count', () => ({ useAttentionSummary: () => state.summary }))
vi.mock('../attention-assets-queue', () => ({ AttentionAssetsQueue: () => null }))
vi.mock('../relationship-suggestions-queue', () => ({ RelationshipSuggestionsQueue: () => null }))
vi.mock('../../dedup-review-queue', () => ({ DedupReviewQueue: () => null }))

const summary = (over: Record<string, unknown>) => {
  state.summary = { counts: {}, withWork: 0, noAssets: false, failed: false, ...over }
}

describe('Needs attention', () => {
  it.each([
    ['no asset yet', { noAssets: true }, 'Needs attention'],
    ['everything done', {}, 'Nothing needs attention'],
    ['still loading', { withWork: undefined }, 'Needs attention'],
  ])('keeps the lead row: %s', (_, over, text) => {
    summary(over)
    const { container } = render(<AttentionWorkspace />)
    const leads = container.querySelectorAll('[data-slot="page-lead"]')
    expect(leads).toHaveLength(1)
    expect(leads[0]).toHaveTextContent(text)
  })

  it('an inventory without assets shows no figure and is not work done', () => {
    summary({ noAssets: true })
    const { container } = render(<AttentionWorkspace />)
    expect(container.querySelector('[data-slot="page-lead"]')?.textContent).not.toMatch(/\d/)
    expect(screen.queryByText('Nothing needs attention')).toBeNull()
    expect(screen.getByText('No assets to check yet')).toBeInTheDocument()
  })
})
