import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import { AssetRiskExplanation } from '../asset-risk-explanation'

const NOTE = 'The score also counts findings you may not open'
const NOTHING = 'No open findings: nothing adds risk to this asset.'

const risk = vi.hoisted(() => ({ hidden: false }))

vi.mock('../../hooks/use-asset-risk', () => ({
  useAssetRisk: () => ({
    isLoading: false,
    error: undefined,
    data: {
      asset_id: 'a1',
      score: risk.hidden ? 50 : 0,
      level: risk.hidden ? 'medium' : 'none',
      pending: false,
      breakdown: {
        model: 'likelihood_impact',
        score: 0,
        findings_score: 0,
        tiers: [],
        exposure: 'public',
        exposure_factor: 100,
        criticality: 'high',
        effective_criticality: 'high',
        crown_jewel: false,
        criticality_factor: 90,
        control_reduction: 0,
      },
      contributors: [],
      counts_hidden_findings: risk.hidden,
      risk_levels: { critical_min: 80, high_min: 60, medium_min: 40, low_min: 20 },
    },
  }),
}))

describe('AssetRiskExplanation', () => {
  beforeEach(() => {
    risk.hidden = false
  })

  it('says that the score counts findings the person may not open', () => {
    risk.hidden = true
    render(<AssetRiskExplanation assetId="a1" />)
    expect(screen.getByText(NOTE)).toBeInTheDocument()
    expect(screen.queryByText(NOTHING)).not.toBeInTheDocument()
  })

  it('says nothing about them otherwise', () => {
    render(<AssetRiskExplanation assetId="a1" />)
    expect(screen.queryByText(NOTE)).not.toBeInTheDocument()
    expect(screen.getByText(NOTHING)).toBeInTheDocument()
  })
})
