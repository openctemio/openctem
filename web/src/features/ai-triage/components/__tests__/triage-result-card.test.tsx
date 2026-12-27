import { describe, it, expect } from 'vitest'
import { render, screen } from '@testing-library/react'
import { TriageResultCard } from '../triage-result-card'
import en from '@/lib/i18n/dictionaries/en/findings.json'
import vi from '@/lib/i18n/dictionaries/vi/findings.json'
import type { AITriageResult } from '../../types'

const result = {
  id: 't1',
  status: 'completed',
  createdAt: '2026-11-01T00:00:00Z',
  summary: 'x',
  severityAssessment: 'high',
  riskScore: 70,
  priorityRank: 50,
  severityJustification: 'because',
  businessImpact: 'impact',
  remediationSteps: [{ step: 1, description: 'patch', effort: 'low' }],
  promptTokens: 10,
  completionTokens: 5,
} as unknown as AITriageResult

describe('TriageResultCard', () => {
  it('takes its text from the catalog', () => {
    render(<TriageResultCard result={result} />)
    expect(screen.getByText(en['findings.aiTriage.card.title'])).toBeInTheDocument()
    expect(screen.getByText(en['findings.aiTriage.card.riskScore'])).toBeInTheDocument()
    expect(screen.getByText(en['findings.aiTriage.card.remediationSteps'])).toBeInTheDocument()
    expect(screen.getByText('Tokens used: 10 input + 5 output = 15 total')).toBeInTheDocument()
  })

  it.each([
    'requester_rights',
    'rights_not_checked',
    'pentest',
    'no_evidence',
    'no_answer',
    'ai_off',
    'paused',
    'switches_not_checked',
  ])('says why nothing was sent (%s), in both languages', (reason) => {
    const key = `findings.aiTriage.notFiled.${reason}`
    render(<TriageResultCard result={{ ...result, notFiled: reason }} />)
    expect(screen.getByText((en as Record<string, string>)[key])).toBeInTheDocument()
    expect(vi).toHaveProperty([key])
  })

  it('says that the AI was asked with older information, in both languages', () => {
    const { rerender } = render(<TriageResultCard result={result} />)
    expect(screen.queryByText(/older information/)).toBeNull()
    rerender(<TriageResultCard result={{ ...result, olderInformation: true }} />)
    expect(screen.getByText(en['findings.aiTriage.olderInformation'])).toBeInTheDocument()
    expect(vi).toHaveProperty(['findings.aiTriage.olderInformation'])
  })

  it.each([
    [['known_exploited'], 'known_exploited'],
    [['internet_reachable'], 'internet_reachable'],
    [['known_exploited', 'internet_reachable'], 'both'],
  ])('says why a lower severity waits for a person (%s)', (why, name) => {
    const key = `findings.aiTriage.lowerSeverity.${name}`
    render(<TriageResultCard result={{ ...result, severityNeedsPerson: why }} />)
    expect(screen.getByText((en as Record<string, string>)[key])).toBeInTheDocument()
    expect(vi).toHaveProperty([key])
  })

  it('shows the one answer with its evidence, and no second figure beside it', () => {
    render(
      <TriageResultCard
        result={{
          ...result,
          falsePositiveLikelihood: 0.3,
          answer: {
            verdict: 'likely_false_positive',
            reasons: [
              {
                text: 'The page is a login form',
                quote: 'HTTP/1.1 302',
                field: 'x',
                from: 0,
                to: 12,
              },
            ],
          },
        }}
      />
    )
    expect(screen.getByText('Likely false positive')).toBeInTheDocument()
    expect(screen.getByText('HTTP/1.1 302')).toBeInTheDocument()
    expect(screen.queryByText('30%')).toBeNull()
    expect(document.body.textContent).not.toMatch(/request/i)
  })

  it('has a Vietnamese value for every card key', () => {
    const keys = Object.keys(en).filter((k) => k.startsWith('findings.aiTriage.card.'))
    expect(keys.length).toBeGreaterThan(10)
    for (const k of keys) expect(vi).toHaveProperty([k])
  })
})
