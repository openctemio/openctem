/**
 * RiskScoreBadge Component Tests
 *
 * Tests that RiskScoreBadge renders correct labels using thresholds from context.
 */

import { describe, it, expect, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import * as React from 'react'
import type { RiskLevelThresholds } from '../types/common.types'
import { assetRiskScan, groupRiskScan, type RiskScan } from '../lib/risk-scan'

// ============================================
// MOCKS
// ============================================

// Mock the risk-scoring-provider to return custom thresholds
const mockThresholds: RiskLevelThresholds = {
  critical_min: 90,
  high_min: 70,
  medium_min: 50,
  low_min: 30,
}

vi.mock('@/context/risk-scoring-provider', () => ({
  useRiskThresholds: vi.fn(() => mockThresholds),
  RiskScoringProvider: ({ children }: { children: React.ReactNode }) =>
    React.createElement('div', null, children),
}))

// Mock tooltip to simplify rendering
vi.mock('@/components/ui/tooltip', () => ({
  Tooltip: ({ children }: { children: React.ReactNode }) =>
    React.createElement('div', null, children),
  TooltipContent: ({ children }: { children: React.ReactNode }) =>
    React.createElement('div', null, children),
  TooltipProvider: ({ children }: { children: React.ReactNode }) =>
    React.createElement('div', null, children),
  TooltipTrigger: (() => {
    const Trigger = React.forwardRef<
      HTMLDivElement,
      { children: React.ReactNode; asChild?: boolean }
    >(({ children, ...props }, ref) => React.createElement('div', { ...props, ref }, children))
    Trigger.displayName = 'TooltipTrigger'
    return Trigger
  })(),
}))

// ============================================
// TESTS
// ============================================

describe('RiskScoreBadge', () => {
  it.each([
    [95, 'Critical'],
    [75, 'High'],
    [55, 'Medium'],
    [35, 'Low'],
    [15, 'Minimal'],
    // Custom thresholds (critical_min=90): 85 is High, not Critical.
    [85, 'High'],
  ])('shows %s with its band %s in the name and tooltip, never as text', async (score, band) => {
    const { RiskScoreBadge } = await import('../components/risk-score-badge')
    const { container } = render(<RiskScoreBadge score={score} scan={{ kind: 'unknown' }} />)
    const el = container.querySelector('[data-slot="severity-badge"]')!
    // Criticality uses the same words; the visible text is the number only.
    expect(el.textContent).toBe(String(score))
    expect(el.getAttribute('aria-label')).toBe(`Risk ${score} of 100, ${band}`)
    expect(el.getAttribute('title')).toBe(`Risk ${score} of 100, ${band}`)
  })

  it('names itself in the text when labelled (phone cards, headers)', async () => {
    const { RiskScoreBadge } = await import('../components/risk-score-badge')
    const { container } = render(<RiskScoreBadge score={73} scan={{ kind: 'unknown' }} labelled />)
    expect(container.textContent).toBe('Risk: 73')
    expect(screen.queryByText(/High/)).not.toBeInTheDocument()
  })
})

describe('a risk score of 0', () => {
  const show = async (scan: RiskScan) => {
    const { RiskScoreBadge } = await import('../components/risk-score-badge')
    return render(<RiskScoreBadge score={0} scan={scan} />).container
  }

  it('says when the scan that found nothing ran', async () => {
    const el = await show(assetRiskScan({ lastScan: { at: '2026-12-20T03:00:00Z' } }))
    expect(el.textContent).toMatch(/^None found, .*2026/)
  })

  it('says "Not scanned yet" for an asset no scan reached, never "No open risk"', async () => {
    const el = await show(assetRiskScan({ lastScan: { at: null } }))
    expect(el.textContent).toContain('Not scanned yet')
    expect(el.innerHTML).not.toMatch(/No open risk/)
  })

  it('claims nothing when the scan state was not read', async () => {
    const el = await show(assetRiskScan({}))
    expect(el.innerHTML).toContain('None known')
  })

  it('does not say none while findings are open', async () => {
    const el = await show(
      assetRiskScan({ findingCount: 2, lastScan: { at: '2026-12-20T03:00:00Z' } })
    )
    expect(el.textContent).toContain('Under 1')
  })

  it('counts the members of a group that were never scanned', async () => {
    // Findings nobody counted: not even a full scan makes the 0 good news.
    expect(groupRiskScan({ assetCount: 5, neverScanned: 0, findingCount: null })).toEqual({
      kind: 'uncounted',
    })
    expect(groupRiskScan({ assetCount: 5, neverScanned: 5 })).toEqual({ kind: 'never' })
    expect(groupRiskScan({ assetCount: 5, neverScanned: 0 })).toEqual({ kind: 'allScanned' })
    expect(groupRiskScan({ assetCount: 5 })).toEqual({ kind: 'unknown' })
    const el = await show(groupRiskScan({ assetCount: 5, neverScanned: 2 }))
    expect(el.textContent).toContain('2 not scanned yet')
  })
})

describe('RiskScoreMeter', () => {
  it('renders score value', async () => {
    const { RiskScoreMeter } = await import('../components/risk-score-badge')
    render(<RiskScoreMeter score={65} showTooltip={false} />)
    expect(screen.getByText('65')).toBeInTheDocument()
  })
})

describe('RiskScoreGauge', () => {
  it('renders score and label', async () => {
    const { RiskScoreGauge } = await import('../components/risk-score-badge')
    render(<RiskScoreGauge score={92} />)
    expect(screen.getByText('92')).toBeInTheDocument()
    expect(screen.getByText('Critical')).toBeInTheDocument()
  })
})

describe('RiskScoreBadge freshness', () => {
  it('shows 0 as no open risk, not Info, where the score comes from reported data', async () => {
    const { RiskScoreBadge } = await import('../components/risk-score-badge')
    const { container } = render(<RiskScoreBadge score={0} scan={{ kind: 'reported' }} />)
    expect(container.textContent).toBe('No open risk')
    expect(container.querySelector('[aria-label="Risk: No open risk"]')).not.toBeNull()
  })

  it('never shows a fake 0 for an asset that was never scored', async () => {
    const { RiskScoreBadge } = await import('../components/risk-score-badge')
    render(<RiskScoreBadge score={0} scan={{ kind: 'unknown' }} state="unscored" />)
    expect(screen.getByText('Not yet scored')).toBeInTheDocument()
    expect(screen.queryByText(/^0 - /)).not.toBeInTheDocument()
  })

  it('shows Calculating for a first score in the queue', async () => {
    const { RiskScoreBadge } = await import('../components/risk-score-badge')
    render(<RiskScoreBadge score={0} scan={{ kind: 'unknown' }} state="calculating" />)
    expect(screen.getByText('Calculating…')).toBeInTheDocument()
    expect(screen.queryByText(/^0 - /)).not.toBeInTheDocument()
  })

  it('keeps the score of a scored asset whose rescore is queued', async () => {
    const { RiskScoreBadge } = await import('../components/risk-score-badge')
    render(<RiskScoreBadge score={75} scan={{ kind: 'unknown' }} state="pending" />)
    expect(screen.getByText('75')).toBeInTheDocument()
    // The clock beside it is explained by the badge's own name and tooltip.
    const badge = screen.getByLabelText(
      /^Risk 75 of 100, .+\. Its inputs changed; the new score is being computed\.$/
    )
    expect(badge).toHaveAttribute('title', badge.getAttribute('aria-label'))
  })
})

describe('riskScoreState', () => {
  it('maps the API freshness fields', async () => {
    const { riskScoreState } = await import('../components/risk-score-badge')
    expect(riskScoreState({})).toBe('scored')
    expect(riskScoreState({ riskScored: true })).toBe('scored')
    expect(riskScoreState({ riskScored: true, riskScorePending: true })).toBe('pending')
    expect(riskScoreState({ riskScored: false })).toBe('unscored')
    expect(riskScoreState({ riskScored: false, riskScorePending: true })).toBe('calculating')
  })
})
