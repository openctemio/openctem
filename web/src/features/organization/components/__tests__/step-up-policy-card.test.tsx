import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

import {
  LEGACY_STEP_UP,
  StepUpPolicyCard,
  choiceOf,
  isChoiceAllowed,
  ruleOf,
  stepUpLooser,
} from '../step-up-policy-card'
import { looseningsOf, signInFormFrom } from '../sign-in-settings'
import type { StepUpPolicy } from '../../types/settings.types'
import enOrg from '@/lib/i18n/dictionaries/en/org.json'
import viOrg from '@/lib/i18n/dictionaries/vi/org.json'

describe('re-verification policy', () => {
  it('maps rules to choices and back', () => {
    expect(choiceOf({ mode: 'every_time' })).toBe('every_time')
    expect(choiceOf({ mode: 'off' })).toBe('off')
    expect(choiceOf({ mode: 'once_per_window', window: '4h' })).toBe('4h')
    expect(ruleOf('session')).toEqual({ mode: 'once_per_window', window: 'session' })
    expect(ruleOf('off')).toEqual({ mode: 'off' })
  })

  it('allows critical only every time or once per 10 minutes (the platform floor)', () => {
    expect(isChoiceAllowed('critical', 'every_time')).toBe(true)
    expect(isChoiceAllowed('critical', '10m')).toBe(true)
    for (const c of ['1h', '4h', '8h', 'session', 'off'] as const) {
      expect(isChoiceAllowed('critical', c)).toBe(false)
    }
    expect(isChoiceAllowed('sensitive', 'off')).toBe(true)
    expect(isChoiceAllowed('routine', 'off')).toBe(true)
  })

  it('asks only the core without a saved policy: sensitive and routine off', () => {
    expect(LEGACY_STEP_UP).toEqual({
      critical: { mode: 'once_per_window', window: '10m' },
      sensitive: { mode: 'off' },
      routine: { mode: 'off' },
    })
    expect(signInFormFrom(undefined).step_up).toEqual(LEGACY_STEP_UP)
  })

  it('flags a policy that asks less often as a loosening to confirm', () => {
    const sensitiveOn: StepUpPolicy = {
      ...LEGACY_STEP_UP,
      sensitive: { mode: 'once_per_window', window: '1h' },
    }
    // Turning the sensitive tier on is stricter; turning it off again is a loosening.
    expect(stepUpLooser(LEGACY_STEP_UP, sensitiveOn)).toBe(false)
    expect(stepUpLooser(sensitiveOn, LEGACY_STEP_UP)).toBe(true)
    const stricter: StepUpPolicy = { ...LEGACY_STEP_UP, critical: { mode: 'every_time' } }
    expect(stepUpLooser(LEGACY_STEP_UP, stricter)).toBe(false)

    const saved = { ...signInFormFrom(undefined), step_up: sensitiveOn }
    expect(looseningsOf(saved, { ...saved, step_up: LEGACY_STEP_UP })).toContain('stepUpLooser')
  })

  it('says in plain words that the core is always asked and sensitive is off until turned on', () => {
    render(<StepUpPolicyCard policy={LEGACY_STEP_UP} onChange={vi.fn()} />)
    expect(screen.getByText('Core actions (always asked)')).toBeInTheDocument()
    expect(
      screen.getByText(/Deleting the organization, handing over ownership/)
    ).toBeInTheDocument()
    expect(
      screen.getByText(/Inviting and adding people.*Off until your organization turns it on\./)
    ).toBeInTheDocument()
    expect(screen.getByTestId('step-up-floor')).toHaveTextContent(
      'API keys and connected apps can never do core or sensitive actions'
    )
    expect(document.body.textContent).not.toContain(' \u00b7 ')
  })

  it('shows every tier with its explanation, and is read-only for non-owners', () => {
    render(<StepUpPolicyCard policy={LEGACY_STEP_UP} onChange={vi.fn()} disabled />)
    expect(screen.getByText('Re-verification')).toBeInTheDocument()
    expect(screen.getByText('Core actions (always asked)')).toBeInTheDocument()
    expect(screen.getByText('Sensitive actions')).toBeInTheDocument()
    expect(screen.getByText('Routine actions')).toBeInTheDocument()
    expect(screen.getByTestId('step-up-floor')).toBeInTheDocument()
    for (const tier of ['critical', 'sensitive', 'routine']) {
      expect(screen.getByTestId(`step-up-${tier}`)).toBeDisabled()
    }
  })

  it('lists the tiers from least to most protected, as on the board', () => {
    render(<StepUpPolicyCard policy={LEGACY_STEP_UP} onChange={vi.fn()} />)
    const order = ['Routine actions', 'Sensitive actions', 'Core actions (always asked)'].map(
      (name) => screen.getByText(name)
    )
    for (let i = 1; i < order.length; i++) {
      expect(
        order[i - 1].compareDocumentPosition(order[i]) & Node.DOCUMENT_POSITION_FOLLOWING
      ).toBeTruthy()
    }
  })
})

describe('re-verification wording', () => {
  const keys = [
    'org.auth.stepUp.critical',
    'org.auth.stepUp.criticalHint',
    'org.auth.stepUp.sensitive',
    'org.auth.stepUp.sensitiveHint',
    'org.auth.stepUp.routineHint',
    'org.auth.stepUp.floor',
    'org.auth.stepUp.choice.off',
  ] as const
  const dict = (d: unknown) => d as Record<string, string>

  it('has every text in English and Vietnamese, without " · " separators', () => {
    for (const k of keys) {
      for (const d of [dict(enOrg), dict(viOrg)]) {
        expect(d[k], k).toBeTruthy()
        expect(d[k]).not.toContain(' · ')
      }
    }
  })

  it('tells an owner that sensitive actions are off until turned on, in both languages', () => {
    expect(dict(enOrg)['org.auth.stepUp.sensitiveHint']).toContain(
      'Off until your organization turns it on.'
    )
    expect(dict(viOrg)['org.auth.stepUp.sensitiveHint']).toContain(
      'Tắt cho đến khi tổ chức của bạn bật lên.'
    )
    expect(dict(enOrg)['org.auth.stepUp.critical']).toBe('Core actions (always asked)')
    expect(dict(viOrg)['org.auth.stepUp.critical']).toBe('Thao tác cốt lõi (luôn được hỏi)')
  })
})
